package integrity_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/bonjoski/kit/dsse"
	"github.com/bonjoski/kit/integrity"
	"github.com/bonjoski/kit/pqc"
)

func TestDualDigestAndVerifyDigestSet(t *testing.T) {
	t.Parallel()

	payload := []byte("dual-digest-verification-payload")
	d := integrity.HashBytes(payload)
	if !integrity.IsValidSHA512Hex(d.SHA512) || !integrity.IsValidSHA256Hex(d.SHA256) {
		t.Fatalf("invalid dual digests: %+v", d)
	}

	if err := integrity.VerifyDigestSet(d.DigestMap(), d, true); err != nil {
		t.Fatalf("VerifyDigestSet strict: %v", err)
	}

	rDig, n, err := integrity.HashReader(bytes.NewReader(payload), 1024)
	if err != nil || n != int64(len(payload)) || rDig != d {
		t.Fatalf("HashReader = (%+v, %d, %v)", rDig, n, err)
	}
}

func TestExtractTarAndZipHappyPath(t *testing.T) {
	t.Parallel()

	// Tar extraction
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	content := []byte("hello tar")
	if err := tw.WriteHeader(&tar.Header{Name: "sub/hello.txt", Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatalf("tar WriteHeader: %v", err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatalf("tar Write: %v", err)
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar Close: %v", err)
	}

	tarDest := filepath.Join(t.TempDir(), "tarout")
	res, err := integrity.ExtractTar(&tarBuf, tarDest, integrity.ExtractOptions{})
	if err != nil {
		t.Fatalf("ExtractTar: %v", err)
	}
	if res.Files != 1 || res.TotalBytes != int64(len(content)) {
		t.Fatalf("unexpected tar ExtractResult: %+v", res)
	}
	got, err := os.ReadFile(filepath.Join(tarDest, "sub", "hello.txt"))
	if err != nil || string(got) != "hello tar" {
		t.Fatalf("extracted tar content = (%q, %v)", got, err)
	}

	// Zip extraction
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	f, err := zw.Create("dir/file.txt")
	if err != nil {
		t.Fatalf("zip Create: %v", err)
	}
	if _, wErr := f.Write([]byte("hello zip")); wErr != nil {
		t.Fatalf("zip Write: %v", wErr)
	}
	if cErr := zw.Close(); cErr != nil {
		t.Fatalf("zip Close: %v", cErr)
	}

	zipDest := filepath.Join(t.TempDir(), "zipout")
	zres, err := integrity.ExtractZip(bytes.NewReader(zipBuf.Bytes()), int64(zipBuf.Len()), zipDest, integrity.ExtractOptions{})
	if err != nil {
		t.Fatalf("ExtractZip: %v", err)
	}
	if zres.Files != 1 {
		t.Fatalf("unexpected zip ExtractResult: %+v", zres)
	}
	zgot, err := os.ReadFile(filepath.Join(zipDest, "dir", "file.txt"))
	if err != nil || string(zgot) != "hello zip" {
		t.Fatalf("extracted zip content = (%q, %v)", zgot, err)
	}
}

func TestVerifyBinaryProvenanceAllThreeLayers(t *testing.T) {
	t.Parallel()

	binDir := t.TempDir()
	binPath := filepath.Join(binDir, "mybin")
	binBytes := []byte("#!/bin/sh\necho ok\n")
	if err := os.WriteFile(binPath, binBytes, 0o755); err != nil {
		t.Fatalf("write binary: %v", err)
	}

	digests := integrity.HashBytes(binBytes)
	priv, err := pqc.GenerateMLDSA87()
	if err != nil {
		t.Fatalf("GenerateMLDSA87: %v", err)
	}
	vk, _ := pqc.VerifyingKeyFromMLDSA87(priv.PublicKey())

	stmt := &dsse.Statement{
		Type: dsse.StatementTypeV1,
		Subject: []dsse.ResourceDescriptor{
			{Name: "mybin", Digest: digests.DigestMap()},
		},
		PredicateType: "https://slsa.dev/provenance/v1",
		Predicate:     json.RawMessage(`{"builder":"local"}`),
	}
	env, err := dsse.SignStatementMLDSA87(stmt, priv, "")
	if err != nil {
		t.Fatalf("SignStatementMLDSA87: %v", err)
	}
	receiptPath := filepath.Join(binDir, "mybin.intoto.jsonl")
	if wErr := dsse.WriteReceiptAtomic(binDir, "mybin.intoto.jsonl", env, 0o600); wErr != nil {
		t.Fatalf("WriteReceiptAtomic: %v", wErr)
	}

	res, err := integrity.VerifyBinaryProvenance(integrity.BinaryProvenanceConfig{
		BinaryPath:         binPath,
		AllowedDirs:        []string{binDir},
		ExpectedDigest:     &digests,
		StrictSHA512:       true,
		RequireAttestation: true,
		ReceiptPath:        receiptPath,
		TrustedKeys:        []pqc.VerifyingKey{vk},
		StrictCNSA2:        true,
	})
	if err != nil {
		t.Fatalf("VerifyBinaryProvenance: %v", err)
	}
	if !res.PathConfined || !res.DigestVerified || !res.AttestationVerified {
		t.Fatalf("expected all 3 layers verified, got %+v", res)
	}
	if res.MatchedKeyID != vk.KeyID() {
		t.Fatalf("MatchedKeyID = %q, want %q", res.MatchedKeyID, vk.KeyID())
	}
}
