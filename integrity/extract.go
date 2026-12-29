package integrity

import (
	"archive/tar"
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"

	"github.com/bonjoski/kit/fsconfine"
)

const (
	// DefaultExtractMaxFiles caps total entries extracted from a single archive.
	DefaultExtractMaxFiles = 10_000
	// DefaultExtractMaxFileBytes caps any single extracted file (64 MiB).
	DefaultExtractMaxFileBytes int64 = 64 << 20
	// DefaultExtractMaxTotalBytes caps cumulative extracted bytes (256 MiB).
	DefaultExtractMaxTotalBytes int64 = 256 << 20
	// DefaultExtractMaxDepth caps directory nesting depth inside archives.
	DefaultExtractMaxDepth = 64
	// DefaultExtractMaxRatio caps zip decompression expansion ratio for files or totals > 64 KiB.
	DefaultExtractMaxRatio = 100
)

var (
	// ErrArchiveSlip indicates a path traversal, absolute path, or malformed archive entry name.
	ErrArchiveSlip = errors.New("integrity: archive path traversal rejected")
	// ErrArchiveBomb indicates an archive exceeded file count, byte limit, or compression ratio.
	ErrArchiveBomb = errors.New("integrity: archive resource limit exceeded")
	// ErrUnsupportedEntry indicates a disallowed archive entry type (symlink, hardlink, device, FIFO).
	ErrUnsupportedEntry = errors.New("integrity: unsupported archive entry type")
	// ErrDuplicateEntry indicates an archive attempted to overwrite an existing extracted file.
	ErrDuplicateEntry = errors.New("integrity: duplicate archive file entry rejected")
)

// ExtractOptions bounds archive extraction to prevent slip, symlink, and bomb attacks.
type ExtractOptions struct {
	MaxFiles            int
	MaxFileBytes        int64
	MaxTotalBytes       int64
	MaxPathDepth        int
	MaxCompressionRatio int
	// AllowOverwrite permits overwriting pre-existing regular files (default false, fail-closed).
	AllowOverwrite bool
}

// ExtractResult summarizes a completed bounded archive extraction.
type ExtractResult struct {
	Files      int
	Dirs       int
	TotalBytes int64
}

func (o ExtractOptions) normalized() (ExtractOptions, error) {
	if o.MaxFiles < 0 || o.MaxFileBytes < 0 || o.MaxTotalBytes < 0 || o.MaxPathDepth < 0 || o.MaxCompressionRatio < 0 {
		return ExtractOptions{}, errors.New("integrity: extract limits must be non-negative")
	}
	if o.MaxFiles == 0 {
		o.MaxFiles = DefaultExtractMaxFiles
	}
	if o.MaxFileBytes == 0 {
		o.MaxFileBytes = DefaultExtractMaxFileBytes
	}
	if o.MaxTotalBytes == 0 {
		o.MaxTotalBytes = DefaultExtractMaxTotalBytes
	}
	if o.MaxPathDepth == 0 {
		o.MaxPathDepth = DefaultExtractMaxDepth
	}
	if o.MaxCompressionRatio == 0 {
		o.MaxCompressionRatio = DefaultExtractMaxRatio
	}
	return o, nil
}

// ExtractTar extracts a tar stream into destDir strictly confined by os.OpenRoot,
// blocking symlinks, hardlinks, devices, path traversal, and decompression bombs.
func ExtractTar(r io.Reader, destDir string, opts ExtractOptions) (*ExtractResult, error) {
	if r == nil {
		return nil, errors.New("integrity: nil tar reader")
	}
	cfg, err := opts.normalized()
	if err != nil {
		return nil, err
	}
	root, _, err := fsconfine.OpenConfinedParentDir(destDir, 0o700, true)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	tr := tar.NewReader(r)
	res := &ExtractResult{}
	entries := 0

	for {
		hdr, nextErr := tr.Next()
		if errors.Is(nextErr, io.EOF) {
			break
		}
		if nextErr != nil {
			return res, fmt.Errorf("integrity: read tar header: %w", nextErr)
		}

		// Skip PAX global/extended metadata records transparently.
		if hdr.Typeflag == tar.TypeXGlobalHeader || hdr.Typeflag == tar.TypeXHeader {
			continue
		}

		entries++
		if entries > cfg.MaxFiles {
			return res, fmt.Errorf("%w: entry count exceeds %d", ErrArchiveBomb, cfg.MaxFiles)
		}

		rel, cleanErr := sanitizeArchivePath(hdr.Name, cfg.MaxPathDepth)
		if cleanErr != nil {
			if rel == "." && hdr.Typeflag == tar.TypeDir {
				continue
			}
			return res, cleanErr
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := mkdirAllConfined(root, rel, sanitizeDirPerm(hdr.FileInfo().Mode())); err != nil {
				return res, err
			}
			res.Dirs++
		case tar.TypeReg:
			if hdr.Size < 0 {
				return res, fmt.Errorf("%w: negative tar entry size", ErrArchiveBomb)
			}
			if hdr.Size > cfg.MaxFileBytes {
				return res, fmt.Errorf("%w: file %q exceeds %d bytes", ErrArchiveBomb, rel, cfg.MaxFileBytes)
			}
			remaining := cfg.MaxTotalBytes - res.TotalBytes
			if remaining < 0 {
				remaining = 0
			}
			fileLimit := min(cfg.MaxFileBytes, remaining)
			n, wErr := extractRegularEntry(root, rel, tr, fileLimit, sanitizeFilePerm(hdr.FileInfo().Mode()), cfg.AllowOverwrite)
			if wErr != nil {
				return res, wErr
			}
			res.Files++
			res.TotalBytes += n
		default:
			return res, fmt.Errorf("%w: tar entry %q has disallowed type %q", ErrUnsupportedEntry, hdr.Name, hdr.Typeflag)
		}
	}
	return res, nil
}

// ExtractZip extracts a zip archive into destDir strictly confined by os.OpenRoot,
// blocking symlinks, path traversal, zip bombs, and compression-ratio amplification.
func ExtractZip(r io.ReaderAt, size int64, destDir string, opts ExtractOptions) (*ExtractResult, error) {
	if r == nil || size < 0 {
		return nil, errors.New("integrity: invalid zip reader or size")
	}
	cfg, err := opts.normalized()
	if err != nil {
		return nil, err
	}
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return nil, fmt.Errorf("integrity: open zip: %w", err)
	}
	if len(zr.File) > cfg.MaxFiles {
		return nil, fmt.Errorf("%w: zip contains %d entries (max %d)", ErrArchiveBomb, len(zr.File), cfg.MaxFiles)
	}

	root, _, err := fsconfine.OpenConfinedParentDir(destDir, 0o700, true)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	res := &ExtractResult{}
	var totalCompressed uint64
	const ratioCheckMinBytes = 64 << 10 // 64 KiB

	for _, f := range zr.File {
		mode := f.Mode()
		if mode&os.ModeSymlink != 0 {
			return res, fmt.Errorf("%w: zip symlink %q rejected", ErrUnsupportedEntry, f.Name)
		}
		if mode&(os.ModeDevice|os.ModeCharDevice|os.ModeNamedPipe|os.ModeSocket) != 0 {
			return res, fmt.Errorf("%w: zip special file %q rejected", ErrUnsupportedEntry, f.Name)
		}

		isDir := f.FileInfo().IsDir() || strings.HasSuffix(f.Name, "/")
		rel, cleanErr := sanitizeArchivePath(f.Name, cfg.MaxPathDepth)
		if cleanErr != nil {
			if rel == "." && isDir {
				continue
			}
			return res, cleanErr
		}

		if isDir {
			if err := mkdirAllConfined(root, rel, sanitizeDirPerm(mode)); err != nil {
				return res, err
			}
			res.Dirs++
			continue
		}

		// Pre-check declared header sizes and compression ratio before opening stream.
		if cfg.MaxFileBytes >= 0 && f.UncompressedSize64 > uint64(cfg.MaxFileBytes) {
			return res, fmt.Errorf("%w: zip entry %q declares %d bytes (max %d)", ErrArchiveBomb, rel, f.UncompressedSize64, cfg.MaxFileBytes)
		}
		if cfg.MaxCompressionRatio > 0 && f.UncompressedSize64 > ratioCheckMinBytes {
			comp := f.CompressedSize64
			if comp == 0 || f.UncompressedSize64/comp > uint64(cfg.MaxCompressionRatio) {
				return res, fmt.Errorf("%w: zip entry %q exceeds compression ratio limit %dx", ErrArchiveBomb, rel, cfg.MaxCompressionRatio)
			}
		}

		remaining := cfg.MaxTotalBytes - res.TotalBytes
		if remaining < 0 {
			remaining = 0
		}
		fileLimit := min(cfg.MaxFileBytes, remaining)

		rc, openErr := f.Open()
		if openErr != nil {
			return res, fmt.Errorf("integrity: open zip entry %q: %w", rel, openErr)
		}
		n, wErr := extractRegularEntry(root, rel, rc, fileLimit, sanitizeFilePerm(mode), cfg.AllowOverwrite)
		closeErr := rc.Close()
		if wErr != nil {
			return res, wErr
		}
		if closeErr != nil {
			_ = root.Remove(rel)
			return res, fmt.Errorf("integrity: close zip entry %q: %w", rel, closeErr)
		}

		totalCompressed += f.CompressedSize64
		newTotal := res.TotalBytes + n

		// Post-check actual per-entry and cumulative decompressed ratios; remove offending file on failure.
		if cfg.MaxCompressionRatio > 0 && n > ratioCheckMinBytes {
			comp := f.CompressedSize64
			if comp == 0 || uint64(n)/comp > uint64(cfg.MaxCompressionRatio) {
				_ = root.Remove(rel)
				return res, fmt.Errorf("%w: zip entry %q actual expansion exceeds ratio limit %dx", ErrArchiveBomb, rel, cfg.MaxCompressionRatio)
			}
		}
		if cfg.MaxCompressionRatio > 0 && newTotal > ratioCheckMinBytes {
			if totalCompressed == 0 || uint64(newTotal)/totalCompressed > uint64(cfg.MaxCompressionRatio) {
				_ = root.Remove(rel)
				return res, fmt.Errorf("%w: zip cumulative expansion exceeds ratio limit %dx", ErrArchiveBomb, cfg.MaxCompressionRatio)
			}
		}

		res.Files++
		res.TotalBytes = newTotal
	}
	return res, nil
}

func sanitizeArchivePath(raw string, maxDepth int) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("%w: empty entry path", ErrArchiveSlip)
	}
	if strings.ContainsRune(raw, '\x00') || strings.ContainsRune(raw, '\\') {
		return "", fmt.Errorf("%w: disallowed character in %q", ErrArchiveSlip, raw)
	}
	if strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("%w: absolute path %q", ErrArchiveSlip, raw)
	}
	// Reject Windows drive-letter prefixes (e.g. "C:foo" or "C:/foo").
	if len(raw) >= 2 && ((raw[0] >= 'A' && raw[0] <= 'Z') || (raw[0] >= 'a' && raw[0] <= 'z')) && raw[1] == ':' {
		return "", fmt.Errorf("%w: drive-prefixed path %q", ErrArchiveSlip, raw)
	}

	trimmed := strings.TrimRight(raw, "/")
	if trimmed == "" || trimmed == "." {
		return ".", fmt.Errorf("%w: root directory entry", ErrArchiveSlip)
	}

	segments := strings.Split(trimmed, "/")
	cleanSegs := make([]string, 0, len(segments))
	for _, seg := range segments {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return "", fmt.Errorf("%w: parent traversal in %q", ErrArchiveSlip, raw)
		}
		cleanSegs = append(cleanSegs, seg)
	}
	if len(cleanSegs) == 0 {
		return ".", fmt.Errorf("%w: empty normalized path %q", ErrArchiveSlip, raw)
	}
	if len(cleanSegs) > maxDepth {
		return "", fmt.Errorf("%w: path depth %d exceeds %d", ErrArchiveBomb, len(cleanSegs), maxDepth)
	}
	return path.Join(cleanSegs...), nil
}

func sanitizeDirPerm(mode os.FileMode) os.FileMode {
	perm := mode.Perm() & 0o755
	if perm == 0 {
		return 0o755
	}
	// Ensure owner can traverse/write created subdirectories.
	return perm | 0o700
}

func sanitizeFilePerm(mode os.FileMode) os.FileMode {
	// Strip setuid/setgid/sticky and world/group-write bits.
	perm := mode.Perm() & 0o755
	if perm == 0 {
		return 0o644
	}
	return perm | 0o600
}

func mkdirAllConfined(root *os.Root, relDir string, perm os.FileMode) error {
	if relDir == "" || relDir == "." {
		return nil
	}
	parts := strings.Split(relDir, "/")
	cur := ""
	for _, p := range parts {
		if cur == "" {
			cur = p
		} else {
			cur = cur + "/" + p
		}
		fi, err := root.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			if mkErr := root.Mkdir(cur, perm); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
				return fmt.Errorf("integrity: mkdir %q: %w", cur, mkErr)
			}
			continue
		}
		if err != nil {
			return fmt.Errorf("integrity: lstat %q: %w", cur, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink directory %q", fsconfine.ErrSymlink, cur)
		}
		if !fi.IsDir() {
			return fmt.Errorf("integrity: path %q exists and is not a directory", cur)
		}
	}
	return nil
}

func extractRegularEntry(root *os.Root, relPath string, src io.Reader, maxBytes int64, perm os.FileMode, allowOverwrite bool) (int64, error) {
	parent := path.Dir(relPath)
	if parent != "." && parent != "" {
		if err := mkdirAllConfined(root, parent, 0o755); err != nil {
			return 0, err
		}
	}

	var preStat os.FileInfo
	if fi, err := root.Lstat(relPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return 0, fmt.Errorf("%w: target %q is a symlink", fsconfine.ErrSymlink, relPath)
		}
		if !fi.Mode().IsRegular() {
			return 0, fmt.Errorf("%w: target %q is not a regular file", fsconfine.ErrNotRegular, relPath)
		}
		if !allowOverwrite {
			return 0, fmt.Errorf("%w: %s", ErrDuplicateEntry, relPath)
		}
		preStat = fi
	} else if !errors.Is(err, os.ErrNotExist) {
		return 0, fmt.Errorf("integrity: lstat %q: %w", relPath, err)
	}

	flags := os.O_CREATE | os.O_WRONLY | nonBlockOpenFlag | noFollowOpenFlag
	if !allowOverwrite {
		flags |= os.O_EXCL
	}

	dst, err := root.OpenFile(relPath, flags, perm)
	if err != nil {
		if errors.Is(err, os.ErrExist) && !allowOverwrite {
			return 0, fmt.Errorf("%w: %s", ErrDuplicateEntry, relPath)
		}
		return 0, fmt.Errorf("integrity: create %q: %w", relPath, err)
	}

	ffi, statErr := dst.Stat()
	if statErr != nil {
		_ = dst.Close()
		return 0, fmt.Errorf("integrity: fstat %q: %w", relPath, statErr)
	}
	if !ffi.Mode().IsRegular() {
		_ = dst.Close()
		return 0, fmt.Errorf("%w: target %q is not a regular file", fsconfine.ErrNotRegular, relPath)
	}
	if preStat != nil && !os.SameFile(preStat, ffi) {
		_ = dst.Close()
		return 0, fmt.Errorf("%w: target %q identity changed during open", fsconfine.ErrSymlink, relPath)
	}
	if allowOverwrite && preStat != nil {
		if truncErr := dst.Truncate(0); truncErr != nil {
			_ = dst.Close()
			return 0, fmt.Errorf("integrity: truncate %q: %w", relPath, truncErr)
		}
	}

	n, copyErr := io.Copy(dst, io.LimitReader(src, maxBytes+1))
	if copyErr != nil {
		_ = dst.Close()
		_ = root.Remove(relPath)
		return 0, fmt.Errorf("integrity: write %q: %w", relPath, copyErr)
	}
	if n > maxBytes {
		_ = dst.Close()
		_ = root.Remove(relPath)
		return 0, fmt.Errorf("%w: entry %q exceeds %d-byte limit", ErrArchiveBomb, relPath, maxBytes)
	}
	if chErr := dst.Chmod(perm); chErr != nil {
		_ = dst.Close()
		_ = root.Remove(relPath)
		return 0, fmt.Errorf("integrity: chmod %q: %w", relPath, chErr)
	}
	if closeErr := dst.Close(); closeErr != nil {
		_ = root.Remove(relPath)
		return 0, fmt.Errorf("integrity: close %q: %w", relPath, closeErr)
	}
	return n, nil
}
