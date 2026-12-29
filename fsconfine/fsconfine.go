// Package fsconfine provides Go 1.24+ os.OpenRoot symlink-safe directory descent,
// atomic file writes, bounded regular-file reads, and strict permission checks.
package fsconfine

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

var (
	// ErrFileTooLarge is returned when a regular file exceeds the caller's maxBytes limit.
	ErrFileTooLarge = errors.New("fsconfine: file exceeds byte limit")
	// ErrNotRegular is returned when a path is not a regular file.
	ErrNotRegular = errors.New("fsconfine: path is not a regular file")
	// ErrSymlink is returned when a symlink is encountered in a confined path.
	ErrSymlink = errors.New("fsconfine: symlink rejected")
	// ErrPermTooOpen is returned when file or directory permissions are broader than allowed.
	ErrPermTooOpen = errors.New("fsconfine: permissions too permissive")
	// ErrFileReplaced is returned when a file inode changes between Lstat and open.
	ErrFileReplaced = errors.New("fsconfine: file replaced during open")
)

func isAllowedSystemRootSymlink(prefix string) bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	if prefix != "/var" && prefix != "/tmp" && prefix != "/etc" {
		return false
	}
	st, err := os.Stat(prefix)
	return err == nil && st.IsDir()
}

// ValidateFilePath cleans path and splits it into directory and non-traversal filename components.
func ValidateFilePath(path string) (clean, dir, base string, err error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return "", "", "", errors.New("fsconfine: empty path")
	}
	clean = filepath.Clean(trimmed)
	dir = filepath.Dir(clean)
	base = filepath.Base(clean)
	if base == "" || base == "." || base == ".." || base == string(filepath.Separator) {
		return "", "", "", fmt.Errorf("fsconfine: invalid filename %q", path)
	}
	return clean, dir, base, nil
}

func validateBaseName(name string) error {
	if name == "" || name == "." || name == ".." {
		return fmt.Errorf("fsconfine: invalid file name %q", name)
	}
	if strings.ContainsRune(name, '\x00') || strings.ContainsRune(name, filepath.Separator) || strings.ContainsRune(name, '/') || strings.ContainsRune(name, '\\') {
		return fmt.Errorf("fsconfine: file name %q contains disallowed separator or NUL", name)
	}
	return nil
}

// CheckPermStrict verifies fi.Mode().Perm() has no bits set outside maxPerm.
// Permission-bit checks are skipped on Windows.
func CheckPermStrict(fi os.FileInfo, maxPerm os.FileMode) error {
	if runtime.GOOS == "windows" || fi == nil {
		return nil
	}
	if fi.Mode().Perm()&^maxPerm != 0 {
		return fmt.Errorf("%w: got %04o, max %04o", ErrPermTooOpen, fi.Mode().Perm(), maxPerm)
	}
	return nil
}

// OpenConfinedParentDir descends from the filesystem root (or allowed Darwin system root)
// strictly via os.Root.Lstat + os.Root.OpenRoot, rejecting symlinked or non-directory
// ancestor segments while optionally creating missing directories with perm.
func OpenConfinedParentDir(parentDir string, perm os.FileMode, create bool) (root *os.Root, created bool, err error) {
	absDir, err := filepath.Abs(parentDir)
	if err != nil {
		return nil, false, fmt.Errorf("fsconfine: resolve directory %q: %w", parentDir, err)
	}
	cleaned := filepath.Clean(absDir)
	vol := filepath.VolumeName(cleaned)
	rest := strings.TrimPrefix(cleaned, vol)
	rest = strings.TrimPrefix(rest, string(filepath.Separator))

	prefix := vol + string(filepath.Separator)
	var parts []string
	if rest != "" {
		parts = strings.Split(rest, string(filepath.Separator))
	}

	rootPrefix := prefix
	startIdx := 0
	if len(parts) > 0 {
		candidate := filepath.Join(prefix, parts[0])
		if isAllowedSystemRootSymlink(candidate) {
			rootPrefix = candidate
			startIdx = 1
		}
	}

	root, err = os.OpenRoot(rootPrefix)
	if err != nil {
		return nil, false, fmt.Errorf("fsconfine: open root %q: %w", rootPrefix, err)
	}

	for _, seg := range parts[startIdx:] {
		if seg == "" || seg == "." {
			continue
		}
		st, lErr := root.Lstat(seg)
		if errors.Is(lErr, os.ErrNotExist) {
			if !create {
				_ = root.Close()
				return nil, false, os.ErrNotExist
			}
			if mkErr := root.Mkdir(seg, perm); mkErr != nil {
				if !errors.Is(mkErr, os.ErrExist) {
					_ = root.Close()
					return nil, false, fmt.Errorf("fsconfine: create dir %q: %w", seg, mkErr)
				}
			} else {
				created = true
			}
			st, lErr = root.Lstat(seg)
		}
		if lErr != nil {
			_ = root.Close()
			return nil, false, fmt.Errorf("fsconfine: lstat dir %q: %w", seg, lErr)
		}
		if st.Mode()&os.ModeSymlink != 0 {
			_ = root.Close()
			return nil, false, fmt.Errorf("%w: directory %s (segment %q)", ErrSymlink, parentDir, seg)
		}
		if !st.IsDir() {
			_ = root.Close()
			return nil, false, fmt.Errorf("fsconfine: path %s component %q is not a directory", parentDir, seg)
		}
		nextRoot, oErr := root.OpenRoot(seg)
		_ = root.Close()
		if oErr != nil {
			return nil, false, fmt.Errorf("fsconfine: descend dir %q: %w", seg, oErr)
		}
		root = nextRoot
	}
	return root, created, nil
}

// EnsureConfinedDir0700 ensures dir exists as a real, owned 0700 directory inside an
// os.OpenRoot-confined parent directory, refusing symlinks at any segment.
func EnsureConfinedDir0700(dir string, isOwned func(os.FileInfo) bool) (bool, error) {
	clean, parentDir, base, err := ValidateFilePath(dir)
	if err != nil {
		return false, err
	}
	parentRoot, createdParent, err := OpenConfinedParentDir(parentDir, 0o700, true)
	if err != nil {
		return false, err
	}
	defer func() { _ = parentRoot.Close() }()

	fi, statErr := parentRoot.Lstat(base)
	if statErr != nil {
		if !errors.Is(statErr, os.ErrNotExist) {
			return false, fmt.Errorf("fsconfine: lstat %s: %w", clean, statErr)
		}
		mkErr := parentRoot.Mkdir(base, 0o700)
		if mkErr == nil {
			return true, nil
		}
		if !errors.Is(mkErr, os.ErrExist) {
			return false, fmt.Errorf("fsconfine: mkdir %s: %w", clean, mkErr)
		}
		fi, statErr = parentRoot.Lstat(base)
		if statErr != nil {
			return false, fmt.Errorf("fsconfine: lstat %s: %w", clean, statErr)
		}
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("%w: directory %s", ErrSymlink, clean)
	}
	if !fi.IsDir() {
		return false, fmt.Errorf("fsconfine: path %s exists and is not a directory", clean)
	}
	if isOwned != nil && !isOwned(fi) {
		return false, fmt.Errorf("fsconfine: refusing foreign-UID directory %s", clean)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		dirFile, openErr := parentRoot.OpenFile(base, os.O_RDONLY|nonBlockOpenFlag|noFollowOpenFlag|dirOpenFlag, 0)
		if openErr != nil {
			return false, fmt.Errorf("fsconfine: open dir %s for chmod: %w", clean, openErr)
		}
		defer func() { _ = dirFile.Close() }()
		st, stErr := dirFile.Stat()
		if stErr != nil {
			return false, fmt.Errorf("fsconfine: stat open dir %s: %w", clean, stErr)
		}
		if !st.IsDir() {
			return false, fmt.Errorf("fsconfine: opened path %s is not a directory", clean)
		}
		if isOwned != nil && !isOwned(st) {
			return false, fmt.Errorf("fsconfine: refusing foreign-UID directory %s", clean)
		}
		if chErr := dirFile.Chmod(0o700); chErr != nil {
			return false, fmt.Errorf("fsconfine: chmod 0700 %s: %w", clean, chErr)
		}
		return true, nil
	}
	return createdParent, nil
}

// OpenConfinedAppendFile opens or creates a regular file for append inside an os.OpenRoot-confined parent directory.
func OpenConfinedAppendFile(path string, perm os.FileMode) (*os.Root, *os.File, error) {
	clean, dir, base, err := ValidateFilePath(path)
	if err != nil {
		return nil, nil, err
	}
	root, _, err := OpenConfinedParentDir(dir, 0o700, true)
	if err != nil {
		return nil, nil, fmt.Errorf("fsconfine: confine parent for %s: %w", clean, err)
	}
	if fi, lErr := root.Lstat(base); lErr == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			_ = root.Close()
			return nil, nil, fmt.Errorf("%w: %s", ErrSymlink, clean)
		}
		if !fi.Mode().IsRegular() {
			_ = root.Close()
			return nil, nil, fmt.Errorf("%w: %s", ErrNotRegular, clean)
		}
	} else if !errors.Is(lErr, os.ErrNotExist) {
		_ = root.Close()
		return nil, nil, fmt.Errorf("fsconfine: lstat %s: %w", clean, lErr)
	}
	f, err := root.OpenFile(base, os.O_CREATE|os.O_WRONLY|os.O_APPEND|nonBlockOpenFlag|noFollowOpenFlag, perm)
	if err != nil {
		_ = root.Close()
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		_ = root.Close()
		if err != nil {
			return nil, nil, err
		}
		return nil, nil, fmt.Errorf("%w: %s", ErrNotRegular, clean)
	}
	return root, f, nil
}

// WriteAtomic writes data to name inside dir using an os.OpenRoot-confined sibling
// O_CREATE|O_EXCL temp file, Chmod, Sync, Close, and atomic Rename.
func WriteAtomic(dir, name string, data []byte, perm os.FileMode) error {
	if err := validateBaseName(name); err != nil {
		return err
	}
	root, _, err := OpenConfinedParentDir(dir, 0o700, true)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	if fi, lErr := root.Lstat(name); lErr == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s", ErrSymlink, name)
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("%w: %s", ErrNotRegular, name)
		}
	} else if !errors.Is(lErr, os.ErrNotExist) {
		return fmt.Errorf("fsconfine: lstat %s: %w", name, lErr)
	}

	var suffix [8]byte
	if _, rErr := rand.Read(suffix[:]); rErr != nil {
		return fmt.Errorf("fsconfine: entropy failure: %w", rErr)
	}
	tmpName := fmt.Sprintf(".%s.tmp.%s", name, hex.EncodeToString(suffix[:]))
	f, err := root.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return fmt.Errorf("fsconfine: create temp file for %s: %w", name, err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = root.Remove(tmpName)
		}
	}()

	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := root.Rename(tmpName, name); err != nil {
		return err
	}
	cleanupTmp = false
	return nil
}

// WriteConfinedFileAtomic writes data atomically to path via WriteAtomic.
func WriteConfinedFileAtomic(path string, data []byte, perm os.FileMode) error {
	_, dir, base, err := ValidateFilePath(path)
	if err != nil {
		return err
	}
	return WriteAtomic(dir, base, data, perm)
}

// ReadRegularBounded reads up to maxBytes from a regular non-symlink file name inside dir.
func ReadRegularBounded(dir, name string, maxBytes int64) ([]byte, error) {
	return ReadRegularBoundedWithCheck(dir, name, maxBytes, nil)
}

// ReadRegularBoundedWithCheck reads up to maxBytes from a regular non-symlink file name
// inside dir, enforcing os.SameFile and validateFI on both Lstat and opened-fd Stat metadata
// to close TOCTOU swaps (callers racing with WriteAtomic should retry on ErrFileReplaced).
func ReadRegularBoundedWithCheck(dir, name string, maxBytes int64, validateFI func(os.FileInfo) error) ([]byte, error) {
	if err := validateBaseName(name); err != nil {
		return nil, err
	}
	if maxBytes < 0 || maxBytes == math.MaxInt64 {
		return nil, errors.New("fsconfine: maxBytes must be in [0, math.MaxInt64)")
	}
	root, _, err := OpenConfinedParentDir(dir, 0o700, false)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	lfi, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %s", ErrSymlink, name)
	}
	if !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s", ErrNotRegular, name)
	}
	if validateFI != nil {
		if vErr := validateFI(lfi); vErr != nil {
			return nil, vErr
		}
	}

	f, err := root.OpenFile(name, os.O_RDONLY|nonBlockOpenFlag|noFollowOpenFlag, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s", ErrNotRegular, name)
	}
	if !os.SameFile(lfi, fi) {
		return nil, fmt.Errorf("%w: %s", ErrFileReplaced, name)
	}
	if validateFI != nil {
		if vErr := validateFI(fi); vErr != nil {
			return nil, vErr
		}
	}

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: %s (%d bytes)", ErrFileTooLarge, name, maxBytes)
	}
	return data, nil
}

// ReadConfinedFileBounded reads up to maxBytes from a regular non-symlink file at path.
func ReadConfinedFileBounded(path string, maxBytes int64) ([]byte, error) {
	_, dir, base, err := ValidateFilePath(path)
	if err != nil {
		return nil, err
	}
	return ReadRegularBounded(dir, base, maxBytes)
}

// ReadConfinedRegularFileWithCheck reads up to maxBytes from a regular non-symlink file at path
// while enforcing validateFI on both Lstat and opened-fd Stat metadata.
func ReadConfinedRegularFileWithCheck(path string, maxBytes int64, validateFI func(os.FileInfo) error) ([]byte, error) {
	_, dir, base, err := ValidateFilePath(path)
	if err != nil {
		return nil, err
	}
	return ReadRegularBoundedWithCheck(dir, base, maxBytes, validateFI)
}

// RemoveConfinedFile unlinks a non-symlink, non-directory path inside an os.OpenRoot-confined parent directory.
func RemoveConfinedFile(path string) error {
	clean, dir, base, err := ValidateFilePath(path)
	if err != nil {
		return err
	}
	root, _, err := OpenConfinedParentDir(dir, 0o700, false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer func() { _ = root.Close() }()

	fi, err := root.Lstat(base)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s", ErrSymlink, clean)
	}
	if fi.IsDir() {
		return fmt.Errorf("%w: %s", ErrNotRegular, clean)
	}
	return root.Remove(base)
}
