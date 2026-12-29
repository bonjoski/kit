package uds

import (
	"errors"
	"fmt"
	"math"
	"net"
	"os"
)

var (
	// ErrUnauthorizedPeer indicates a peer credential check failed (UID/PID mismatch).
	ErrUnauthorizedPeer = errors.New("uds: unauthorized peer credential")
	// ErrNotUnixConn indicates a non-Unix net.Conn was passed to GetPeerCred.
	ErrNotUnixConn = errors.New("uds: connection is not a unix socket")
)

// PeerCred holds kernel-verified peer process credentials obtained via
// LOCAL_PEERCRED/LOCAL_PEERPID (macOS) or SO_PEERCRED (Linux).
type PeerCred struct {
	PID int
	UID uint32
	GID uint32
}

// GetPeerCred extracts kernel-verified credentials from an accepted *net.UnixConn.
func GetPeerCred(conn net.Conn) (*PeerCred, error) {
	uconn, ok := conn.(*net.UnixConn)
	if !ok || uconn == nil {
		return nil, ErrNotUnixConn
	}
	return getUnixPeerCred(uconn)
}

// RequireSameUID verifies cred has a valid PID and matches the current process's UID.
func RequireSameUID(cred *PeerCred) error {
	if cred == nil || cred.PID <= 0 {
		return fmt.Errorf("%w: missing or invalid peer pid", ErrUnauthorizedPeer)
	}
	uid := os.Getuid()
	if uid < 0 || uint64(uid) > math.MaxUint32 {
		return fmt.Errorf("%w: unsupported uid %d", ErrUnauthorizedPeer, uid)
	}
	if cred.UID != uint32(uid) {
		return fmt.Errorf("%w: peer uid %d != local uid %d", ErrUnauthorizedPeer, cred.UID, uid)
	}
	return nil
}
