//go:build unix

package uds

import (
	"errors"
	"fmt"
	"math"
	"os"
	"syscall"
)

func isConnRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}

const (
	noFollowOpenFlag = syscall.O_NOFOLLOW
	nonBlockOpenFlag = syscall.O_NONBLOCK
	dirOpenFlag      = syscall.O_DIRECTORY
)

func isSharedSystemDir(cleaned string) bool {
	switch cleaned {
	case "/", "/tmp", "/var", "/etc", "/var/tmp", "/private", "/private/tmp", "/private/var", "/private/etc", "/private/var/tmp":
		return true
	default:
		return false
	}
}

func verifyDirOwnedAnd0700(parent *os.Root, seg string, st os.FileInfo) error {
	if st.Mode()&os.ModeSticky != 0 {
		return fmt.Errorf("%w: refusing sticky-bit shared directory %q", ErrPermTooOpen, seg)
	}
	if err := checkOwnedByCurrentUser(st); err != nil {
		return err
	}
	if st.Mode().Perm()&0o077 == 0 {
		return nil
	}
	f, err := parent.OpenFile(seg, os.O_RDONLY|nonBlockOpenFlag|noFollowOpenFlag|dirOpenFlag, 0)
	if err != nil {
		return fmt.Errorf("uds: open dir %q for chmod: %w", seg, err)
	}
	defer func() { _ = f.Close() }()

	ffi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("uds: fstat dir %q: %w", seg, err)
	}
	if !ffi.IsDir() || !os.SameFile(st, ffi) {
		return fmt.Errorf("%w: dir %q changed during chmod", ErrSymlink, seg)
	}
	if ffi.Mode()&os.ModeSticky != 0 {
		return fmt.Errorf("%w: refusing sticky-bit shared directory %q", ErrPermTooOpen, seg)
	}
	if err := checkOwnedByCurrentUser(ffi); err != nil {
		return err
	}
	if err := f.Chmod(0o700); err != nil {
		return fmt.Errorf("uds: chmod 0700 %q: %w", seg, err)
	}
	return nil
}

func checkOwnedByCurrentUser(fi os.FileInfo) error {
	stat, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || stat == nil {
		return nil
	}
	uid := os.Getuid()
	if uid < 0 || uint64(uid) > math.MaxUint32 {
		return fmt.Errorf("uds: invalid current uid %d", uid)
	}
	if stat.Uid != uint32(uid) {
		return fmt.Errorf("%w: directory owned by uid %d (expected %d)", ErrPermTooOpen, stat.Uid, uid)
	}
	return nil
}
