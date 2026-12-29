// Package auditlog implements an append-only 0600 os.OpenRoot-confined,
// SHA-512 hash-chained JSONL forensic audit log writer and verifier.
package auditlog

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/bonjoski/kit/fsconfine"
)

const (
	// GenesisHash is the PrevHash value of sequence 1 in every hash chain (64 zero bytes hex).
	GenesisHash = "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"

	// DefaultMaxLineBytes caps a single JSONL audit entry (1 MiB).
	DefaultMaxLineBytes = 1 << 20
	// DefaultMaxFileBytes caps total bytes read during open/verification (64 MiB).
	DefaultMaxFileBytes int64 = 64 << 20

	hashDomainPrefix = "bonjoski-auditlog-v1\n"
)

var (
	// ErrChainBroken indicates a tampered, truncated, reordered, or forged hash-chain entry.
	ErrChainBroken = errors.New("auditlog: hash chain integrity violation")
	// ErrWriterClosed indicates an Append was attempted on a closed Writer.
	ErrWriterClosed = errors.New("auditlog: writer is closed")
	// ErrLineTooLarge indicates an audit log line exceeded MaxLineBytes.
	ErrLineTooLarge = errors.New("auditlog: log entry exceeds maximum line size")
)

// Record is the caller-supplied payload to append to the audit log.
type Record struct {
	Timestamp time.Time
	EventType string
	Actor     string
	Action    string
	Resource  string
	Outcome   string
	Metadata  map[string]any
}

// Entry is a single persisted hash-chained JSONL record.
type Entry struct {
	Seq       uint64          `json:"seq"`
	Timestamp string          `json:"timestamp"`
	EventType string          `json:"event_type"`
	Actor     string          `json:"actor"`
	Action    string          `json:"action"`
	Resource  string          `json:"resource,omitempty"`
	Outcome   string          `json:"outcome"`
	Metadata  json.RawMessage `json:"metadata,omitempty"`
	PrevHash  string          `json:"prev_hash"`
	Hash      string          `json:"hash"`
}

type canonicalPreimage struct {
	Seq       uint64          `json:"seq"`
	Timestamp string          `json:"timestamp"`
	EventType string          `json:"event_type"`
	Actor     string          `json:"actor"`
	Action    string          `json:"action"`
	Resource  string          `json:"resource,omitempty"`
	Outcome   string          `json:"outcome"`
	Metadata  json.RawMessage `json:"metadata,omitempty"`
	PrevHash  string          `json:"prev_hash"`
}

// VerifyResult summarizes a verified audit log hash chain.
type VerifyResult struct {
	Count    uint64
	LastSeq  uint64
	LastHash string
}

// Options configures Writer and verification limits.
type Options struct {
	// SyncOnAppend calls file.Sync() after every append (default true).
	SyncOnAppend *bool
	// MaxLineBytes bounds individual JSONL lines (default DefaultMaxLineBytes).
	MaxLineBytes int
	// MaxFileBytes bounds total bytes read when loading/verifying existing logs (default DefaultMaxFileBytes).
	MaxFileBytes int64
	// Now overrides time.Now for deterministic timestamps.
	Now func() time.Time
}

// Writer appends tamper-evident SHA-512 hash-chained JSONL entries to a confined 0600 file.
type Writer struct {
	mu           sync.Mutex
	root         *os.Root
	file         *os.File
	closed       bool
	corrupted    bool
	syncOnAppend bool
	maxLineBytes int
	now          func() time.Time
	lastSeq      uint64
	lastHash     string
}

func validateOptions(opts Options) (maxLine int, maxFile int64, err error) {
	if opts.MaxLineBytes < 0 || opts.MaxLineBytes == math.MaxInt {
		return 0, 0, errors.New("auditlog: MaxLineBytes must be in [0, math.MaxInt)")
	}
	if opts.MaxFileBytes < 0 || opts.MaxFileBytes == math.MaxInt64 {
		return 0, 0, errors.New("auditlog: MaxFileBytes must be in [0, math.MaxInt64)")
	}
	maxLine = opts.MaxLineBytes
	if maxLine == 0 {
		maxLine = DefaultMaxLineBytes
	}
	maxFile = opts.MaxFileBytes
	if maxFile == 0 {
		maxFile = DefaultMaxFileBytes
	}
	return maxLine, maxFile, nil
}

// Open opens or creates an append-only 0600 audit log inside an os.OpenRoot-confined
// directory, rejecting symlinks, non-regular files, overly permissive modes, and
// pre-existing tampered hash chains.
func Open(path string, opts Options) (*Writer, error) {
	maxLine, maxFile, err := validateOptions(opts)
	if err != nil {
		return nil, err
	}
	syncOnAppend := true
	if opts.SyncOnAppend != nil {
		syncOnAppend = *opts.SyncOnAppend
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	clean, dir, base, err := fsconfine.ValidateFilePath(path)
	if err != nil {
		return nil, err
	}
	root, _, err := fsconfine.OpenConfinedParentDir(dir, 0o700, true)
	if err != nil {
		return nil, fmt.Errorf("auditlog: confine parent dir for %s: %w", clean, err)
	}

	var preStat os.FileInfo
	if fi, lErr := root.Lstat(base); lErr == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			_ = root.Close()
			return nil, fmt.Errorf("%w: %s", fsconfine.ErrSymlink, clean)
		}
		if !fi.Mode().IsRegular() {
			_ = root.Close()
			return nil, fmt.Errorf("%w: %s", fsconfine.ErrNotRegular, clean)
		}
		preStat = fi
	} else if !errors.Is(lErr, os.ErrNotExist) {
		_ = root.Close()
		return nil, fmt.Errorf("auditlog: lstat %s: %w", clean, lErr)
	}

	f, err := root.OpenFile(base, os.O_CREATE|os.O_RDWR|os.O_APPEND|nonBlockOpenFlag|noFollowOpenFlag, 0o600)
	if err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("auditlog: open %s: %w", clean, err)
	}

	ffi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		_ = root.Close()
		return nil, fmt.Errorf("auditlog: fstat %s: %w", clean, err)
	}
	if !ffi.Mode().IsRegular() {
		_ = f.Close()
		_ = root.Close()
		return nil, fmt.Errorf("%w: %s", fsconfine.ErrNotRegular, clean)
	}
	if preStat != nil && !os.SameFile(preStat, ffi) {
		_ = f.Close()
		_ = root.Close()
		return nil, fmt.Errorf("%w: file identity changed during open", fsconfine.ErrSymlink)
	}
	if permErr := fsconfine.CheckPermStrict(ffi, 0o600); permErr != nil {
		_ = f.Close()
		_ = root.Close()
		return nil, fmt.Errorf("auditlog: %w", permErr)
	}

	// Verify existing chain from offset 0 before accepting new appends.
	if _, seekErr := f.Seek(0, io.SeekStart); seekErr != nil {
		_ = f.Close()
		_ = root.Close()
		return nil, fmt.Errorf("auditlog: seek start: %w", seekErr)
	}
	res, err := VerifyReader(f, Options{
		MaxLineBytes: maxLine,
		MaxFileBytes: maxFile,
	})
	if err != nil {
		_ = f.Close()
		_ = root.Close()
		return nil, fmt.Errorf("auditlog: existing log failed verification: %w", err)
	}

	lastHash := GenesisHash
	if res.Count > 0 {
		lastHash = res.LastHash
	}

	return &Writer{
		root:         root,
		file:         f,
		syncOnAppend: syncOnAppend,
		maxLineBytes: maxLine,
		now:          nowFn,
		lastSeq:      res.LastSeq,
		lastHash:     lastHash,
	}, nil
}

// Append writes a new hash-chained JSONL entry atomically under the writer mutex.
func (w *Writer) Append(ctx context.Context, rec Record) (*Entry, error) {
	if ctx == nil {
		return nil, errors.New("auditlog: nil context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(rec.EventType) == "" {
		return nil, errors.New("auditlog: event_type is required")
	}
	if strings.TrimSpace(rec.Actor) == "" {
		return nil, errors.New("auditlog: actor is required")
	}
	if strings.TrimSpace(rec.Action) == "" {
		return nil, errors.New("auditlog: action is required")
	}
	if strings.TrimSpace(rec.Outcome) == "" {
		return nil, errors.New("auditlog: outcome is required")
	}

	var canonicalMeta json.RawMessage
	if len(rec.Metadata) > 0 {
		rawMeta, err := json.Marshal(rec.Metadata)
		if err != nil {
			return nil, fmt.Errorf("auditlog: marshal metadata: %w", err)
		}
		canonicalMeta, err = canonicalizeJSON(rawMeta)
		if err != nil {
			return nil, fmt.Errorf("auditlog: canonicalize metadata: %w", err)
		}
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return nil, ErrWriterClosed
	}
	if w.corrupted {
		return nil, fmt.Errorf("%w: writer fault-latched after unrecoverable partial write", ErrChainBroken)
	}

	ts := rec.Timestamp
	if ts.IsZero() {
		ts = w.now().UTC()
	} else {
		ts = ts.UTC()
	}

	nextSeq := w.lastSeq + 1
	entry := Entry{
		Seq:       nextSeq,
		Timestamp: ts.Format(time.RFC3339Nano),
		EventType: rec.EventType,
		Actor:     rec.Actor,
		Action:    rec.Action,
		Resource:  rec.Resource,
		Outcome:   rec.Outcome,
		Metadata:  canonicalMeta,
		PrevHash:  w.lastHash,
	}

	hashHex, err := computeEntryHash(&entry)
	if err != nil {
		return nil, err
	}
	entry.Hash = hashHex

	line, err := json.Marshal(&entry)
	if err != nil {
		return nil, fmt.Errorf("auditlog: marshal entry: %w", err)
	}
	if len(line)+1 > w.maxLineBytes {
		return nil, fmt.Errorf("%w: %d > %d", ErrLineTooLarge, len(line)+1, w.maxLineBytes)
	}
	line = append(line, '\n')

	fi, statErr := w.file.Stat()
	if statErr != nil {
		return nil, fmt.Errorf("auditlog: stat before append: %w", statErr)
	}
	origSize := fi.Size()

	n, writeErr := w.file.Write(line)
	if writeErr != nil || n != len(line) {
		if truncErr := w.file.Truncate(origSize); truncErr != nil {
			w.corrupted = true
			return nil, fmt.Errorf("auditlog: partial write recovery failed (fault-latched): %w", truncErr)
		}
		if writeErr != nil {
			return nil, fmt.Errorf("auditlog: write entry: %w", writeErr)
		}
		return nil, fmt.Errorf("auditlog: short write (%d/%d bytes)", n, len(line))
	}
	if w.syncOnAppend {
		if syncErr := w.file.Sync(); syncErr != nil {
			_ = w.file.Truncate(origSize)
			w.corrupted = true
			return nil, fmt.Errorf("auditlog: sync entry (fault-latched): %w", syncErr)
		}
	}

	w.lastSeq = entry.Seq
	w.lastHash = entry.Hash
	cp := entry
	return &cp, nil
}

// Close flushes and closes the underlying file and os.Root handle.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true

	var firstErr error
	if w.file != nil {
		if err := w.file.Close(); err != nil {
			firstErr = err
		}
		w.file = nil
	}
	if w.root != nil {
		if err := w.root.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		w.root = nil
	}
	return firstErr
}

// VerifyFile opens path via os.OpenRoot + O_NOFOLLOW + os.SameFile, checks 0600 perms,
// and verifies the complete SHA-512 hash chain.
func VerifyFile(path string, opts Options) (*VerifyResult, error) {
	if _, _, vErr := validateOptions(opts); vErr != nil {
		return nil, vErr
	}
	clean, dir, base, err := fsconfine.ValidateFilePath(path)
	if err != nil {
		return nil, err
	}
	root, _, err := fsconfine.OpenConfinedParentDir(dir, 0o700, false)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	lfi, err := root.Lstat(base)
	if err != nil {
		return nil, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %s", fsconfine.ErrSymlink, clean)
	}
	if !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s", fsconfine.ErrNotRegular, clean)
	}

	f, err := root.OpenFile(base, os.O_RDONLY|nonBlockOpenFlag|noFollowOpenFlag, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	ffi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !ffi.Mode().IsRegular() || !os.SameFile(lfi, ffi) {
		return nil, fmt.Errorf("%w: file identity changed during open", fsconfine.ErrSymlink)
	}
	if err := fsconfine.CheckPermStrict(ffi, 0o600); err != nil {
		return nil, fmt.Errorf("auditlog: %w", err)
	}
	return VerifyReader(f, opts)
}

// VerifyReader validates every entry in a hash-chained JSONL stream from sequence 1.
func VerifyReader(r io.Reader, opts Options) (*VerifyResult, error) {
	if r == nil {
		return nil, errors.New("auditlog: nil reader")
	}
	maxLine, maxFile, err := validateOptions(opts)
	if err != nil {
		return nil, err
	}

	br := bufio.NewReaderSize(io.LimitReader(r, maxFile+1), min(64<<10, maxLine+1))
	var (
		totalRead int64
		count     uint64
		prevHash  = GenesisHash
	)

	for {
		line, err := readBoundedLine(br, maxLine)
		if err != nil {
			if errors.Is(err, io.EOF) && len(line) == 0 {
				break
			}
			if !errors.Is(err, io.EOF) {
				return nil, err
			}
		}
		totalRead += int64(len(line))
		if totalRead > maxFile {
			return nil, fmt.Errorf("%w: log stream exceeds %d bytes", ErrChainBroken, maxFile)
		}

		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("%w: blank line injected at entry %d", ErrChainBroken, count+1)
		}

		var entry Entry
		if decErr := decodeStrictEntry(trimmed, &entry); decErr != nil {
			return nil, fmt.Errorf("%w: entry %d malformed: %w", ErrChainBroken, count+1, decErr)
		}

		expectedSeq := count + 1
		if entry.Seq != expectedSeq {
			return nil, fmt.Errorf("%w: entry seq %d != expected %d", ErrChainBroken, entry.Seq, expectedSeq)
		}
		if subtle.ConstantTimeCompare([]byte(entry.PrevHash), []byte(prevHash)) != 1 {
			return nil, fmt.Errorf("%w: entry %d prev_hash mismatch", ErrChainBroken, entry.Seq)
		}

		expectedHash, hErr := computeEntryHash(&entry)
		if hErr != nil {
			return nil, fmt.Errorf("%w: entry %d hash error: %w", ErrChainBroken, entry.Seq, hErr)
		}
		if subtle.ConstantTimeCompare([]byte(entry.Hash), []byte(expectedHash)) != 1 {
			return nil, fmt.Errorf("%w: entry %d hash mismatch", ErrChainBroken, entry.Seq)
		}

		count = entry.Seq
		prevHash = entry.Hash

		if errors.Is(err, io.EOF) {
			break
		}
	}

	res := &VerifyResult{
		Count:   count,
		LastSeq: count,
	}
	if count > 0 {
		res.LastHash = prevHash
	}
	return res, nil
}

func computeEntryHash(e *Entry) (string, error) {
	var canonicalMeta json.RawMessage
	if len(bytes.TrimSpace(e.Metadata)) > 0 && !bytes.Equal(bytes.TrimSpace(e.Metadata), []byte("null")) {
		var err error
		canonicalMeta, err = canonicalizeJSON(e.Metadata)
		if err != nil {
			return "", err
		}
	}
	pre := canonicalPreimage{
		Seq:       e.Seq,
		Timestamp: e.Timestamp,
		EventType: e.EventType,
		Actor:     e.Actor,
		Action:    e.Action,
		Resource:  e.Resource,
		Outcome:   e.Outcome,
		Metadata:  canonicalMeta,
		PrevHash:  e.PrevHash,
	}
	raw, err := json.Marshal(&pre)
	if err != nil {
		return "", fmt.Errorf("auditlog: marshal canonical preimage: %w", err)
	}
	h := sha512.New()
	_, _ = h.Write([]byte(hashDomainPrefix))
	_, _ = h.Write(raw)
	return hex.EncodeToString(h.Sum(nil)), nil
}

const maxJSONNestingDepth = 64

func canonicalizeJSON(raw []byte) (json.RawMessage, error) {
	if err := rejectDuplicateJSONKeys(raw, maxJSONNestingDepth); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing JSON in metadata")
	}
	out, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(out), nil
}

func decodeStrictEntry(line []byte, dst *Entry) error {
	if err := rejectDuplicateJSONKeys(line, maxJSONNestingDepth); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON data rejected")
	}
	return nil
}

func rejectDuplicateJSONKeys(data []byte, maxDepth int) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := walkJSONValue(dec, 0, maxDepth); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON token")
	}
	return nil
}

func walkJSONValue(dec *json.Decoder, depth, maxDepth int) error {
	if depth > maxDepth {
		return errors.New("JSON nesting depth exceeded")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		seenFold := make(map[string]struct{})
		for dec.More() {
			keyTok, kErr := dec.Token()
			if kErr != nil {
				return kErr
			}
			key, isStr := keyTok.(string)
			if !isStr {
				return errors.New("expected string key")
			}
			if _, dup := seen[key]; dup {
				return fmt.Errorf("duplicate JSON key %q rejected", key)
			}
			fk := canonicalFoldKey(key)
			if _, dup := seenFold[fk]; dup {
				return fmt.Errorf("case-folded duplicate JSON key %q rejected", key)
			}
			seen[key] = struct{}{}
			seenFold[fk] = struct{}{}
			if vErr := walkJSONValue(dec, depth+1, maxDepth); vErr != nil {
				return vErr
			}
		}
		_, err = dec.Token()
		return err
	case '[':
		for dec.More() {
			if vErr := walkJSONValue(dec, depth+1, maxDepth); vErr != nil {
				return vErr
			}
		}
		_, err = dec.Token()
		return err
	default:
		return fmt.Errorf("unexpected JSON delimiter %q", delim)
	}
}

func canonicalFoldKey(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		minR := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < minR {
				minR = f
			}
		}
		b.WriteRune(minR)
	}
	return b.String()
}

func readBoundedLine(br *bufio.Reader, maxLine int) ([]byte, error) {
	var buf []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(buf)+len(frag) > maxLine {
			return nil, ErrLineTooLarge
		}
		buf = append(buf, frag...)
		if err == nil {
			return buf, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return buf, err
	}
}
