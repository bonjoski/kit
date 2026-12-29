//go:build unix

package integrity_test

import (
	"archive/tar"
	"bytes"
	"errors"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/bonjoski/kit/fsconfine"
	"github.com/bonjoski/kit/integrity"
)

func TestRegressionExtractOverwriteFIFOBlocked(t *testing.T) {
	t.Parallel()

	dest := t.TempDir()
	fifoPath := filepath.Join(dest, "trap.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	_ = tw.WriteHeader(&tar.Header{Name: "trap.fifo", Mode: 0o644, Size: 4, Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte("data"))
	_ = tw.Close()

	if _, err := integrity.ExtractTar(&buf, dest, integrity.ExtractOptions{AllowOverwrite: true}); !errors.Is(err, fsconfine.ErrNotRegular) {
		t.Fatalf("expected ErrNotRegular on FIFO overwrite without blocking, got %v", err)
	}
}
