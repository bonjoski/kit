//go:build linux

package uds

import (
	"errors"
	"fmt"
	"math"
	"net"

	"golang.org/x/sys/unix"
)

func getUnixPeerCred(uconn *net.UnixConn) (*PeerCred, error) {
	rawConn, err := uconn.SyscallConn()
	if err != nil {
		return nil, fmt.Errorf("uds: syscall conn: %w", err)
	}

	var (
		ucred  *unix.Ucred
		sysErr error
	)
	ctrlErr := rawConn.Control(func(fd uintptr) {
		if fd > math.MaxInt {
			sysErr = errors.New("uds: file descriptor out of range")
			return
		}
		ucred, sysErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	})
	if ctrlErr != nil {
		return nil, fmt.Errorf("uds: raw conn control: %w", ctrlErr)
	}
	if sysErr != nil {
		return nil, fmt.Errorf("uds: SO_PEERCRED failed: %w", sysErr)
	}
	if ucred == nil || ucred.Pid <= 0 {
		return nil, fmt.Errorf("%w: invalid SO_PEERCRED pid", ErrUnauthorizedPeer)
	}

	return &PeerCred{
		PID: int(ucred.Pid),
		UID: ucred.Uid,
		GID: ucred.Gid,
	}, nil
}
