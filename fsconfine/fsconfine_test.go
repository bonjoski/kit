package fsconfine

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWriteAtomicAndReadRegularBounded(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "nested", "state")
	want := []byte("hello confined world")
	if err := WriteAtomic(dir, "state.json", want, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadRegularBounded(dir, "state.json", int64(len(want)))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(filepath.Join(dir, "state.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := CheckPermStrict(fi, 0o600); err != nil {
			t.Fatalf("expected 0600 perms: %v", err)
		}
	}
	if err := RemoveConfinedFile(filepath.Join(dir, "state.json")); err != nil {
		t.Fatal(err)
	}
	if err := RemoveConfinedFile(filepath.Join(dir, "missing.json")); err != nil {
		t.Fatal(err)
	}
}

func TestEnsureConfinedDir0700AndAppend(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "vault")
	if _, err := EnsureConfinedDir0700(dir, nil); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		changed, err := EnsureConfinedDir0700(dir, nil)
		if err != nil || !changed {
			t.Fatalf("expected chmod fix: changed=%v err=%v", changed, err)
		}
		fi, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := CheckPermStrict(fi, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	logPath := filepath.Join(dir, "audit.log")
	root, f, err := OpenConfinedAppendFile(logPath, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteString("line1\n")
	_ = f.Close()
	_ = root.Close()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ReadConfinedFileBounded(logPath, 1024)
	if err != nil || string(got) != "line1\n" {
		t.Fatalf("unexpected append content: %q err=%v", got, err)
	}
}
