package fsconfine

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
)

func TestAdversarialSymlinkAndTraversalRejected(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Leaf symlink escape.
	leafLink := filepath.Join(base, "link.txt")
	if err := os.Symlink(outside, leafLink); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegularBounded(base, "link.txt", 1024); !errors.Is(err, ErrSymlink) {
		t.Fatalf("expected ErrSymlink on read, got %v", err)
	}
	if err := WriteAtomic(base, "link.txt", []byte("x"), 0o600); !errors.Is(err, ErrSymlink) {
		t.Fatalf("expected ErrSymlink on write, got %v", err)
	}
	if err := RemoveConfinedFile(leafLink); !errors.Is(err, ErrSymlink) {
		t.Fatalf("expected ErrSymlink on remove, got %v", err)
	}

	// Ancestor symlink escape.
	realDir := t.TempDir()
	dirLink := filepath.Join(base, "anc")
	if err := os.Symlink(realDir, dirLink); err != nil {
		t.Fatal(err)
	}
	if err := WriteAtomic(dirLink, "file.txt", []byte("x"), 0o600); !errors.Is(err, ErrSymlink) {
		t.Fatalf("expected ErrSymlink on ancestor dir, got %v", err)
	}

	// Name traversal / separator rejection.
	for _, bad := range []string{"", ".", "..", "../evil", "a/b", "a\\b", "a\x00b"} {
		if err := WriteAtomic(base, bad, []byte("x"), 0o600); err == nil {
			t.Errorf("expected rejection for name %q", bad)
		}
		if _, err := ReadRegularBounded(base, bad, 1024); err == nil {
			t.Errorf("expected rejection for read name %q", bad)
		}
	}
}

func TestAdversarialOversizedNonRegularAndPerms(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := WriteAtomic(dir, "big.bin", make([]byte, 128), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegularBounded(dir, "big.bin", 64); !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("expected ErrFileTooLarge, got %v", err)
	}

	// Directory rejected as non-regular file.
	sub := filepath.Join(dir, "subdir")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegularBounded(dir, "subdir", 64); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("expected ErrNotRegular on directory, got %v", err)
	}

	if runtime.GOOS != "windows" {
		openPath := filepath.Join(dir, "open.txt")
		if err := os.WriteFile(openPath, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(openPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := CheckPermStrict(fi, 0o600); !errors.Is(err, ErrPermTooOpen) {
			t.Fatalf("expected ErrPermTooOpen, got %v", err)
		}
	}
}

func TestAdversarialReadRegularBoundedMaxInt64Rejected(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := WriteAtomic(dir, "nonempty.txt", []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegularBounded(dir, "nonempty.txt", math.MaxInt64); err == nil {
		t.Fatal("expected error for math.MaxInt64 maxBytes")
	}
}

func TestOpenConfinedParentDirCreatedFlagAccurateOnRace(t *testing.T) {
	t.Parallel()
	target := filepath.Join(t.TempDir(), "race-dir")
	var createdCount atomic.Int64
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			root, created, err := OpenConfinedParentDir(target, 0o700, true)
			if err != nil {
				t.Errorf("OpenConfinedParentDir failed: %v", err)
				return
			}
			if created {
				createdCount.Add(1)
			}
			_ = root.Close()
		}()
	}
	wg.Wait()
	if got := createdCount.Load(); got != 1 {
		t.Fatalf("expected exactly 1 caller to report created=true, got %d", got)
	}
}

func TestAdversarialConcurrentAtomicWrites(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := range 20 {
				payload := fmt.Sprintf("worker=%d iter=%d", id, j)
				if err := WriteAtomic(dir, "shared.txt", []byte(payload), 0o600); err != nil {
					t.Errorf("worker %d iter %d: %v", id, j, err)
				}
			}
		}(i)
	}
	wg.Wait()
	data, err := ReadRegularBounded(dir, "shared.txt", 1024)
	if err != nil || len(data) == 0 {
		t.Fatalf("expected valid final file: data=%q err=%v", data, err)
	}
}

func TestReadConfinedRegularFileWithCheck(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "checked.txt")
	if err := WriteConfinedFileAtomic(path, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	var calls int
	data, err := ReadConfinedRegularFileWithCheck(path, 64, func(fi os.FileInfo) error {
		calls++
		return CheckPermStrict(fi, 0o600)
	})
	if err != nil || string(data) != "ok" {
		t.Fatalf("unexpected result: data=%q err=%v", data, err)
	}
	if calls != 2 {
		t.Fatalf("expected validateFI to run on both Lstat and opened-fd Stat (2 calls), got %d", calls)
	}
	sentinel := errors.New("rejected metadata")
	if data, err := ReadConfinedRegularFileWithCheck(path, 64, func(os.FileInfo) error {
		return sentinel
	}); data != nil || !errors.Is(err, sentinel) {
		t.Fatalf("expected nil data and validateFI lstat error, got data=%q err=%v", data, err)
	}

	// Post-open fd Stat rejection (call 2).
	callNum := 0
	if data, err := ReadConfinedRegularFileWithCheck(path, 64, func(os.FileInfo) error {
		callNum++
		if callNum == 2 {
			return sentinel
		}
		return nil
	}); data != nil || !errors.Is(err, sentinel) {
		t.Fatalf("expected nil data and post-open validateFI error, got data=%q err=%v", data, err)
	}

	// Inode swap between Lstat and open triggers ErrFileReplaced.
	swapped := false
	if data, err := ReadConfinedRegularFileWithCheck(path, 64, func(os.FileInfo) error {
		if !swapped {
			swapped = true
			return WriteConfinedFileAtomic(path, []byte("new-inode"), 0o600)
		}
		return nil
	}); data != nil || !errors.Is(err, ErrFileReplaced) {
		t.Fatalf("expected nil data and ErrFileReplaced on inode swap, got data=%q err=%v", data, err)
	}
}
