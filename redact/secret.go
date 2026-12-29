// Package redact provides generic secret wrappers, memory zeroing, Shannon entropy,
// credential scrubbing patterns, and a concurrency-safe deterministic TokenMap.
package redact

import "log/slog"

const redactedPlaceholder = "[REDACTED]"

// Secret wraps a sensitive string or byte slice so that fmt, slog, text, and JSON
// serialization automatically emit "[REDACTED]" instead of the underlying value.
type Secret[T ~string | ~[]byte] struct {
	val T
}

// NewSecret wraps val in a redacting Secret container.
func NewSecret[T ~string | ~[]byte](val T) Secret[T] {
	return Secret[T]{val: val}
}

// Reveal returns the underlying secret value. Callers should limit scope and call
// ZeroBytes on byte slices when finished.
func (s Secret[T]) Reveal() T {
	return s.val
}

// IsEmpty reports whether the wrapped value has zero length.
func (s Secret[T]) IsEmpty() bool {
	return len(s.val) == 0
}

// LogValue implements slog.LogValuer.
func (s Secret[T]) LogValue() slog.Value {
	return slog.StringValue(redactedPlaceholder)
}

// String implements fmt.Stringer.
func (s Secret[T]) String() string {
	return redactedPlaceholder
}

// GoString implements fmt.GoStringer.
func (s Secret[T]) GoString() string {
	return redactedPlaceholder
}

// MarshalText implements encoding.TextMarshaler.
func (s Secret[T]) MarshalText() ([]byte, error) {
	return []byte(redactedPlaceholder), nil
}

// MarshalJSON implements json.Marshaler.
func (s Secret[T]) MarshalJSON() ([]byte, error) {
	return []byte(`"[REDACTED]"`), nil
}
