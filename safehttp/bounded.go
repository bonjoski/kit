package safehttp

import (
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
)

// DefaultMaxDrainBytes is the default cap used by DrainAndClose for keep-alive reuse.
const DefaultMaxDrainBytes int64 = 4096

// ReadBounded reads up to maxBytes from r using io.LimitReader(r, maxBytes+1)
// and returns ErrBodyTooLarge if the stream exceeds maxBytes.
func ReadBounded(r io.Reader, maxBytes int64) ([]byte, error) {
	if r == nil {
		return nil, errors.New("safehttp: nil reader")
	}
	if maxBytes < 0 || maxBytes == math.MaxInt64 {
		return nil, errors.New("safehttp: maxBytes must be in [0, math.MaxInt64)")
	}
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: limit %d bytes", ErrBodyTooLarge, maxBytes)
	}
	return data, nil
}

// DrainAndClose discards up to maxDrain bytes from rc (defaulting to DefaultMaxDrainBytes
// when maxDrain <= 0) before closing rc so HTTP/1.1 keep-alive connections can be reused safely.
func DrainAndClose(rc io.ReadCloser, maxDrain int64) error {
	if rc == nil {
		return nil
	}
	if maxDrain <= 0 {
		maxDrain = DefaultMaxDrainBytes
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(rc, maxDrain))
	return rc.Close()
}

// MaxBytesMiddleware wraps each incoming request body in http.MaxBytesReader(w, r.Body, maxBytes).
func MaxBytesMiddleware(maxBytes int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if maxBytes > 0 && r.Body != nil {
				r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
			}
			next.ServeHTTP(w, r)
		})
	}
}
