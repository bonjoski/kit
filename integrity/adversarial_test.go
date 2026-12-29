package integrity_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/bonjoski/kit/fsconfine"
	"github.com/bonjoski/kit/integrity"
	"github.com/bonjoski/kit/testkit"
)

func TestAdversarialTarSlipSymlinkAndBomb(t *testing.T) {
	t.Parallel()

	// 1. Path traversal tar slip
	var slipBuf bytes.Buffer
	tw := tar.NewWriter(&slipBuf)
	_ = tw.WriteHeader(&tar.Header{Name: "../../etc/evil", Mode: 0o644, Size: 4, Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte("evil"))
	_ = tw.Close()
	if _, err := integrity.ExtractTar(&slipBuf, t.TempDir(), integrity.ExtractOptions{}); !errors.Is(err, integrity.ErrArchiveSlip) {
		t.Fatalf("expected ErrArchiveSlip, got %v", err)
	}

	// 2. Tar symlink entry MUST be rejected
	var symBuf bytes.Buffer
	tw2 := tar.NewWriter(&symBuf)
	_ = tw2.WriteHeader(&tar.Header{Name: "escape", Linkname: "/etc/passwd", Typeflag: tar.TypeSymlink})
	_ = tw2.Close()
	if _, err := integrity.ExtractTar(&symBuf, t.TempDir(), integrity.ExtractOptions{}); !errors.Is(err, integrity.ErrUnsupportedEntry) {
		t.Fatalf("expected ErrUnsupportedEntry for symlink, got %v", err)
	}

	// 3. Tar byte limit bomb MUST be rejected
	var bombBuf bytes.Buffer
	tw3 := tar.NewWriter(&bombBuf)
	big := bytes.Repeat([]byte("A"), 2048)
	_ = tw3.WriteHeader(&tar.Header{Name: "big.bin", Mode: 0o644, Size: int64(len(big)), Typeflag: tar.TypeReg})
	_, _ = tw3.Write(big)
	_ = tw3.Close()
	if _, err := integrity.ExtractTar(&bombBuf, t.TempDir(), integrity.ExtractOptions{MaxFileBytes: 1024}); !errors.Is(err, integrity.ErrArchiveBomb) {
		t.Fatalf("expected ErrArchiveBomb for oversized tar file, got %v", err)
	}

	// 4. Duplicate entry overwrite smuggling MUST be rejected when AllowOverwrite is false
	var dupBuf bytes.Buffer
	tw4 := tar.NewWriter(&dupBuf)
	_ = tw4.WriteHeader(&tar.Header{Name: "a.txt", Mode: 0o644, Size: 1, Typeflag: tar.TypeReg})
	_, _ = tw4.Write([]byte("1"))
	_ = tw4.WriteHeader(&tar.Header{Name: "a.txt", Mode: 0o644, Size: 1, Typeflag: tar.TypeReg})
	_, _ = tw4.Write([]byte("2"))
	_ = tw4.Close()
	if _, err := integrity.ExtractTar(&dupBuf, t.TempDir(), integrity.ExtractOptions{}); !errors.Is(err, integrity.ErrDuplicateEntry) {
		t.Fatalf("expected ErrDuplicateEntry, got %v", err)
	}
}

func TestAdversarialZipSlipSymlinkAndBomb(t *testing.T) {
	t.Parallel()

	// 1. Zip slip
	var slipZip bytes.Buffer
	zw := zip.NewWriter(&slipZip)
	f, _ := zw.Create("../escape.txt")
	_, _ = f.Write([]byte("nope"))
	_ = zw.Close()
	if _, err := integrity.ExtractZip(bytes.NewReader(slipZip.Bytes()), int64(slipZip.Len()), t.TempDir(), integrity.ExtractOptions{}); !errors.Is(err, integrity.ErrArchiveSlip) {
		t.Fatalf("expected ErrArchiveSlip for zip, got %v", err)
	}

	// 2. Zip symlink
	var symZip bytes.Buffer
	zw2 := zip.NewWriter(&symZip)
	hdr := &zip.FileHeader{Name: "link"}
	hdr.SetMode(os.ModeSymlink | 0o777)
	f2, _ := zw2.CreateHeader(hdr)
	_, _ = f2.Write([]byte("/etc/passwd"))
	_ = zw2.Close()
	if _, err := integrity.ExtractZip(bytes.NewReader(symZip.Bytes()), int64(symZip.Len()), t.TempDir(), integrity.ExtractOptions{}); !errors.Is(err, integrity.ErrUnsupportedEntry) {
		t.Fatalf("expected ErrUnsupportedEntry for zip symlink, got %v", err)
	}

	// 3. Zip compression ratio bomb (2 MiB zeros compresses tiny)
	var ratioZip bytes.Buffer
	zw3 := zip.NewWriter(&ratioZip)
	f3, _ := zw3.Create("zeros.bin")
	_, _ = f3.Write(make([]byte, 2<<20))
	_ = zw3.Close()
	if _, err := integrity.ExtractZip(bytes.NewReader(ratioZip.Bytes()), int64(ratioZip.Len()), t.TempDir(), integrity.ExtractOptions{
		MaxFileBytes:        10 << 20,
		MaxTotalBytes:       10 << 20,
		MaxCompressionRatio: 50,
	}); !errors.Is(err, integrity.ErrArchiveBomb) {
		t.Fatalf("expected ErrArchiveBomb for high-ratio zip bomb, got %v", err)
	}
}

func TestAdversarialDigestAndProvenanceGates(t *testing.T) {
	t.Parallel()

	d := integrity.HashBytes([]byte("real"))
	// SHA-256-only must fail under strictSHA512.
	if err := integrity.VerifyDigestSet(map[string]string{"sha256": d.SHA256}, d, true); !errors.Is(err, integrity.ErrSHA512Required) {
		t.Fatalf("expected ErrSHA512Required, got %v", err)
	}
	// Multi-digest AND: valid SHA-512 + bad SHA-256 MUST fail.
	bad256 := integrity.HashBytes([]byte("tampered")).SHA256
	if err := integrity.VerifyDigestSet(map[string]string{"sha512": d.SHA512, "sha256": bad256}, d, true); !errors.Is(err, integrity.ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch on partial tamper, got %v", err)
	}

	// Symlink binary MUST be blocked.
	testkit.AssertSymlinkEscapeBlocked(t, func(linkPath string) error {
		_, err := integrity.VerifyBinaryProvenance(integrity.BinaryProvenanceConfig{BinaryPath: linkPath})
		return err
	})

	// World-writable binary MUST be blocked on Unix.
	if runtime.GOOS != "windows" {
		binPath := filepath.Join(t.TempDir(), "writable-bin")
		if err := os.WriteFile(binPath, []byte("bin"), 0o777); err != nil {
			t.Fatalf("write: %v", err)
		}
		if err := os.Chmod(binPath, 0o777); err != nil {
			t.Fatalf("chmod: %v", err)
		}
		if _, err := integrity.VerifyBinaryProvenance(integrity.BinaryProvenanceConfig{BinaryPath: binPath}); !errors.Is(err, integrity.ErrInsecureBinaryPerms) {
			t.Fatalf("expected ErrInsecureBinaryPerms, got %v", err)
		}
	}

	// Binary outside AllowedDirs MUST be blocked.
	otherDir := t.TempDir()
	binPath := filepath.Join(otherDir, "tool")
	_ = os.WriteFile(binPath, []byte("x"), 0o755)
	if _, err := integrity.VerifyBinaryProvenance(integrity.BinaryProvenanceConfig{
		BinaryPath:  binPath,
		AllowedDirs: []string{t.TempDir()},
	}); !errors.Is(err, integrity.ErrDisallowedDirectory) {
		t.Fatalf("expected ErrDisallowedDirectory, got %v", err)
	}
}

func TestRegressionExtractOverwriteRegularAndSymlinkBlocked(t *testing.T) {
	t.Parallel()

	dest := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(outside, []byte("x"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(dest, "item.txt")); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	_ = tw.WriteHeader(&tar.Header{Name: "item.txt", Mode: 0o644, Size: 2, Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte("hi"))
	_ = tw.Close()
	if _, err := integrity.ExtractTar(&buf, dest, integrity.ExtractOptions{AllowOverwrite: true}); !errors.Is(err, fsconfine.ErrSymlink) {
		t.Fatalf("expected ErrSymlink on symlink overwrite, got %v", err)
	}

	// Regular file overwrite with AllowOverwrite: true truncates only after SameFile check.
	regDest := t.TempDir()
	if err := os.WriteFile(filepath.Join(regDest, "ok.txt"), []byte("longer-old-content"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	var buf2 bytes.Buffer
	tw2 := tar.NewWriter(&buf2)
	_ = tw2.WriteHeader(&tar.Header{Name: "ok.txt", Mode: 0o644, Size: 3, Typeflag: tar.TypeReg})
	_, _ = tw2.Write([]byte("new"))
	_ = tw2.Close()
	if _, err := integrity.ExtractTar(&buf2, regDest, integrity.ExtractOptions{AllowOverwrite: true}); err != nil {
		t.Fatalf("expected regular file overwrite to succeed, got %v", err)
	}
	got, err := os.ReadFile(filepath.Join(regDest, "ok.txt"))
	if err != nil || string(got) != "new" {
		t.Fatalf("expected post-SameFile truncated content %q, got %q (err=%v)", "new", got, err)
	}
}

func TestRegressionZipBombCleanupAndCumulativeRatio(t *testing.T) {
	t.Parallel()

	// Multiple 96 KiB zero files compress to a few hundred bytes; cumulative ratio > 50x MUST fail
	// and remove the offending extracted file from disk.
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	for _, name := range []string{"part1.bin", "part2.bin"} {
		f, _ := zw.Create(name)
		_, _ = f.Write(make([]byte, 96<<10))
	}
	_ = zw.Close()

	dest := t.TempDir()
	if _, err := integrity.ExtractZip(bytes.NewReader(zipBuf.Bytes()), int64(zipBuf.Len()), dest, integrity.ExtractOptions{
		MaxFileBytes:        10 << 20,
		MaxTotalBytes:       10 << 20,
		MaxCompressionRatio: 50,
	}); !errors.Is(err, integrity.ErrArchiveBomb) {
		t.Fatalf("expected ErrArchiveBomb for high-ratio small zip entries, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(dest, "part1.bin")); !os.IsNotExist(statErr) {
		t.Fatalf("expected bomb entry part1.bin to be cleaned up from disk, statErr=%v", statErr)
	}
}

func TestRegressionStrictCNSA2EnforcesLayer2SHA512(t *testing.T) {
	t.Parallel()

	binDir := t.TempDir()
	binPath := filepath.Join(binDir, "tool")
	data := []byte("binary-content")
	if err := os.WriteFile(binPath, data, 0o755); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	dig := integrity.HashBytes(data)

	// StrictCNSA2: true (even with StrictSHA512: false) MUST reject SHA-256-only ExpectedDigest in Layer 2.
	if _, err := integrity.VerifyBinaryProvenance(integrity.BinaryProvenanceConfig{
		BinaryPath:     binPath,
		ExpectedDigest: &integrity.DualDigest{SHA256: dig.SHA256},
		StrictCNSA2:    true,
	}); !errors.Is(err, integrity.ErrSHA512Required) {
		t.Fatalf("expected ErrSHA512Required in Layer 2 when StrictCNSA2=true, got %v", err)
	}
}
