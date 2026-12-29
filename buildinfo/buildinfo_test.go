package buildinfo

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestVersionMatchesFile(t *testing.T) {
	t.Parallel()
	if err := CheckVersionFile(filepath.Join("..", "VERSION"), Version); err != nil {
		t.Fatal(err)
	}
}

func TestResolve(t *testing.T) {
	t.Parallel()
	info := Resolve("demo", "1.2.3", "abc123", "2026-12-29T00:00:00Z")
	if info.Name != "demo" || info.Version != "1.2.3" || info.Commit != "abc123" || info.Date != "2026-12-29T00:00:00Z" {
		t.Fatalf("unexpected Info: %+v", info)
	}
	if info.GoVersion != runtime.Version() {
		t.Fatalf("GoVersion = %q, want %q", info.GoVersion, runtime.Version())
	}

	def := Resolve("", "", "", "")
	if def.Version != "dev" {
		t.Fatalf("default Version = %q, want dev", def.Version)
	}
}

func TestCheckVersionFileErrors(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	mismatch := filepath.Join(dir, "VERSION")
	if err := os.WriteFile(mismatch, []byte("9.9.9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckVersionFile(mismatch, "0.1.0"); err == nil {
		t.Fatal("expected mismatch error")
	}

	empty := filepath.Join(dir, "EMPTY")
	if err := os.WriteFile(empty, []byte("  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckVersionFile(empty, "0.1.0"); err == nil {
		t.Fatal("expected empty file error")
	}

	if err := CheckVersionFile(filepath.Join(dir, "MISSING"), "0.1.0"); err == nil {
		t.Fatal("expected missing file error")
	}

	big := filepath.Join(dir, "BIG")
	if err := os.WriteFile(big, make([]byte, maxVersionFileBytes+10), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckVersionFile(big, "0.1.0"); err == nil {
		t.Fatal("expected oversized file error")
	}
}
