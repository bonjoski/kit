package redact

import "runtime"

// ZeroBytes overwrites b with zero bytes and retains a liveness barrier
// to discourage dead-store elimination.
func ZeroBytes(b []byte) {
	if len(b) == 0 {
		return
	}
	clear(b)
	runtime.KeepAlive(b)
}
