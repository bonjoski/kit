// Package uds provides hardened Unix Domain Socket listeners (0700 parent dir,
// 0600 socket perms, <104 byte sockaddr_un check, os.SameFile stale-socket unlink),
// kernel peer credential verification (LOCAL_PEERCRED/SO_PEERCRED), connection-capped
// per-frame-deadline servers, and confined advisory file locks (flock).
package uds

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// MaxSocketPathBytes is the strict portable ceiling for sockaddr_un.sun_path
	// (< 104 bytes on macOS/BSD including the trailing NUL terminator).
	MaxSocketPathBytes = 103

	defaultStaleProbeTimeout = 200 * time.Millisecond
)

var (
	// ErrPathTooLong indicates a Unix socket path is >= 104 bytes.
	ErrPathTooLong = errors.New("uds: socket path exceeds 103-byte sockaddr_un limit")
	// ErrSymlink indicates a symlink was encountered in the socket path or an ancestor directory.
	ErrSymlink = errors.New("uds: symlink rejected")
	// ErrNotSocket indicates a pre-existing non-socket file occupies the target socket path.
	ErrNotSocket = errors.New("uds: existing path is not a unix socket")
	// ErrSocketInUse indicates an active listener is already serving the target socket path.
	ErrSocketInUse = errors.New("uds: socket path is already in use")
	// ErrPermTooOpen indicates directory or file permissions are broader than allowed.
	ErrPermTooOpen = errors.New("uds: permissions too permissive")
	// ErrUnsupportedPlatform indicates a Unix-only operation was invoked on an unsupported OS.
	ErrUnsupportedPlatform = errors.New("uds: unsupported platform")
)

// ValidateSocketPath validates that socketPath is non-empty, NUL-free, resolves to a valid
// directory + base name, and fits strictly under macOS/BSD's 104-byte sockaddr_un limit.
func ValidateSocketPath(socketPath string) (clean, dir, base string, err error) {
	trimmed := strings.TrimSpace(socketPath)
	if trimmed == "" {
		return "", "", "", errors.New("uds: empty socket path")
	}
	if strings.ContainsRune(trimmed, '\x00') {
		return "", "", "", errors.New("uds: socket path contains NUL byte")
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", "", "", fmt.Errorf("uds: resolve socket path: %w", err)
	}
	clean = filepath.Clean(abs)
	if len(clean) > MaxSocketPathBytes {
		return "", "", "", fmt.Errorf("%w: %d bytes > %d", ErrPathTooLong, len(clean), MaxSocketPathBytes)
	}
	dir = filepath.Dir(clean)
	base = filepath.Base(clean)
	if base == "" || base == "." || base == ".." || base == string(filepath.Separator) {
		return "", "", "", fmt.Errorf("uds: invalid socket filename %q", socketPath)
	}
	return clean, dir, base, nil
}

// Listener wraps a hardened Unix domain socket listener that verifies inode identity
// via os.SameFile before unlinking on Close.
type Listener struct {
	net.Listener
	root      *os.Root
	path      string
	base      string
	boundStat os.FileInfo

	closeOnce sync.Once
	closed    atomic.Bool
}

// Listen creates a hardened 0600 Unix domain socket inside an os.OpenRoot-confined
// 0700 parent directory, safely probing and inode-verifying any stale socket before unlink.
func Listen(ctx context.Context, socketPath string) (*Listener, error) {
	if ctx == nil {
		return nil, errors.New("uds: nil context")
	}
	if runtime.GOOS == "windows" {
		return nil, ErrUnsupportedPlatform
	}
	clean, dir, base, err := ValidateSocketPath(socketPath)
	if err != nil {
		return nil, err
	}

	root, err := openConfinedDir0700(dir, true)
	if err != nil {
		return nil, err
	}

	// Inspect any pre-existing target path inside the confined parent root.
	if preStat, lErr := root.Lstat(base); lErr == nil {
		if preStat.Mode()&os.ModeSymlink != 0 {
			_ = root.Close()
			return nil, fmt.Errorf("%w: %s", ErrSymlink, clean)
		}
		if preStat.Mode()&os.ModeSocket == 0 {
			_ = root.Close()
			return nil, fmt.Errorf("%w: %s", ErrNotSocket, clean)
		}
		if rmErr := removeStaleSocket(ctx, root, clean, base, preStat); rmErr != nil {
			_ = root.Close()
			return nil, rmErr
		}
	} else if !errors.Is(lErr, os.ErrNotExist) {
		_ = root.Close()
		return nil, fmt.Errorf("uds: lstat %s: %w", clean, lErr)
	}

	var lc net.ListenConfig
	rawLn, err := lc.Listen(ctx, "unix", clean)
	if err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("uds: listen %s: %w", clean, err)
	}

	// Prevent Go's UnixListener from blindly unlinking socketPath without os.SameFile verification.
	if ul, ok := rawLn.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}

	boundStat, err := root.Lstat(base)
	if err != nil {
		_ = rawLn.Close()
		_ = root.Close()
		return nil, fmt.Errorf("uds: lstat bound socket %s: %w", clean, err)
	}
	if boundStat.Mode()&os.ModeSymlink != 0 || boundStat.Mode()&os.ModeSocket == 0 {
		_ = rawLn.Close()
		_ = root.Close()
		return nil, fmt.Errorf("%w: bound path %s changed", ErrNotSocket, clean)
	}

	if chErr := chmodSocket0600(clean, root, base, boundStat); chErr != nil {
		_ = rawLn.Close()
		_ = unlinkIfSameFile(root, base, boundStat)
		_ = root.Close()
		return nil, chErr
	}

	// Refresh stat after chmod to capture final metadata.
	finalStat, err := root.Lstat(base)
	if err != nil || !os.SameFile(boundStat, finalStat) {
		_ = rawLn.Close()
		_ = unlinkIfSameFile(root, base, boundStat)
		_ = root.Close()
		return nil, fmt.Errorf("%w: socket identity changed after chmod", ErrSymlink)
	}
	if finalStat.Mode().Perm()&^0o600 != 0 {
		_ = rawLn.Close()
		_ = unlinkIfSameFile(root, base, finalStat)
		_ = root.Close()
		return nil, fmt.Errorf("%w: socket mode %04o", ErrPermTooOpen, finalStat.Mode().Perm())
	}

	return &Listener{
		Listener:  rawLn,
		root:      root,
		path:      clean,
		base:      base,
		boundStat: finalStat,
	}, nil
}

// Path returns the cleaned absolute socket path.
func (l *Listener) Path() string {
	return l.path
}

// Close closes the underlying listener and unlinks the socket file ONLY if os.SameFile
// confirms the inode matches the socket originally bound by this Listener.
func (l *Listener) Close() error {
	var closeErr error
	l.closeOnce.Do(func() {
		l.closed.Store(true)
		if l.Listener != nil {
			closeErr = l.Listener.Close()
		}
		if l.root != nil {
			if err := unlinkIfSameFile(l.root, l.base, l.boundStat); err != nil && closeErr == nil {
				closeErr = err
			}
			if err := l.root.Close(); err != nil && closeErr == nil {
				closeErr = err
			}
			l.root = nil
		}
	})
	return closeErr
}

func removeStaleSocket(ctx context.Context, root *os.Root, cleanPath, base string, preStat os.FileInfo) error {
	probeCtx, cancel := context.WithTimeout(ctx, defaultStaleProbeTimeout)
	defer cancel()

	var d net.Dialer
	conn, err := d.DialContext(probeCtx, "unix", cleanPath)
	if err == nil {
		_ = conn.Close()
		return fmt.Errorf("%w: %s", ErrSocketInUse, cleanPath)
	}
	// Fail closed: ONLY treat explicit ECONNREFUSED as a stale socket. Timeouts, EAGAIN,
	// EMFILE, EACCES, or context cancellation must never unlink a potentially active daemon.
	if !isConnRefused(err) {
		return fmt.Errorf("%w: probe %s failed (%w)", ErrSocketInUse, cleanPath, err)
	}

	// Re-verify inode before unlink to defeat TOCTOU swap races.
	postStat, lErr := root.Lstat(base)
	if errors.Is(lErr, os.ErrNotExist) {
		return nil
	}
	if lErr != nil {
		return fmt.Errorf("uds: re-lstat stale socket %s: %w", cleanPath, lErr)
	}
	if postStat.Mode()&os.ModeSymlink != 0 || postStat.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("%w: path %s changed during stale probe", ErrNotSocket, cleanPath)
	}
	if !os.SameFile(preStat, postStat) {
		return fmt.Errorf("%w: socket inode changed during stale probe", ErrSocketInUse)
	}
	if rmErr := root.Remove(base); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
		return fmt.Errorf("uds: remove stale socket %s: %w", cleanPath, rmErr)
	}
	return nil
}

func unlinkIfSameFile(root *os.Root, base string, expected os.FileInfo) error {
	if root == nil || expected == nil {
		return nil
	}
	cur, err := root.Lstat(base)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if cur.Mode()&os.ModeSymlink != 0 || cur.Mode()&os.ModeSocket == 0 {
		return nil
	}
	if !os.SameFile(expected, cur) {
		return nil
	}
	if err := root.Remove(base); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func chmodSocket0600(cleanPath string, root *os.Root, base string, expected os.FileInfo) error {
	// Re-check inode inside confined root and apply dirfd-confined root.Chmod (no path TOCTOU).
	cur, err := root.Lstat(base)
	if err != nil {
		return fmt.Errorf("uds: lstat before chmod %s: %w", cleanPath, err)
	}
	if !os.SameFile(expected, cur) || cur.Mode()&os.ModeSocket == 0 || cur.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: socket path changed before chmod", ErrSymlink)
	}
	if err := root.Chmod(base, 0o600); err != nil {
		return fmt.Errorf("uds: confined chmod 0600 %s: %w", cleanPath, err)
	}
	return nil
}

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

func openConfinedDir0700(dir string, create bool) (*os.Root, error) {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("uds: resolve dir %q: %w", dir, err)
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

	remaining := parts[startIdx:]
	// Fail closed on Unix if target parent is a shared/system directory directly
	// (even as uid 0 on Linux or via /private/tmp, /var/tmp, etc.).
	if runtime.GOOS != "windows" && (len(remaining) == 0 || isSharedSystemDir(cleaned)) {
		return nil, fmt.Errorf("%w: refusing shared or system directory %s (use an owned 0700 subdirectory)", ErrPermTooOpen, cleaned)
	}

	root, err := os.OpenRoot(rootPrefix)
	if err != nil {
		return nil, fmt.Errorf("uds: open root %q: %w", rootPrefix, err)
	}

	for i, seg := range remaining {
		if seg == "" || seg == "." {
			continue
		}
		isLeaf := i == len(remaining)-1
		st, lErr := root.Lstat(seg)
		if errors.Is(lErr, os.ErrNotExist) {
			if !create {
				_ = root.Close()
				return nil, os.ErrNotExist
			}
			if mkErr := root.Mkdir(seg, 0o700); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
				_ = root.Close()
				return nil, fmt.Errorf("uds: mkdir %q: %w", seg, mkErr)
			}
			st, lErr = root.Lstat(seg)
		}
		if lErr != nil {
			_ = root.Close()
			return nil, fmt.Errorf("uds: lstat %q: %w", seg, lErr)
		}
		if st.Mode()&os.ModeSymlink != 0 {
			_ = root.Close()
			return nil, fmt.Errorf("%w: directory segment %q", ErrSymlink, seg)
		}
		if !st.IsDir() {
			_ = root.Close()
			return nil, fmt.Errorf("uds: path segment %q is not a directory", seg)
		}

		if isLeaf && runtime.GOOS != "windows" {
			if err := verifyDirOwnedAnd0700(root, seg, st); err != nil {
				_ = root.Close()
				return nil, err
			}
		}

		nextRoot, oErr := root.OpenRoot(seg)
		_ = root.Close()
		if oErr != nil {
			return nil, fmt.Errorf("uds: descend %q: %w", seg, oErr)
		}
		root = nextRoot
	}
	return root, nil
}
