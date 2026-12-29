//go:build darwin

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
		xucred  *unix.Xucred
		credErr error
		peerPID int
		pidErr  error
	)

	ctrlErr := rawConn.Control(func(fd uintptr) {
		if fd > math.MaxInt {
			credErr = errors.New("uds: file descriptor out of range")
			return
		}
		ifd := int(fd)
		xucred, credErr = unix.GetsockoptXucred(ifd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if credErr != nil {
			return
		}
		peerPID, pidErr = unix.GetsockoptInt(ifd, unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	})
	if ctrlErr != nil {
		return nil, fmt.Errorf("uds: raw conn control: %w", ctrlErr)
	}
	if credErr != nil {
		return nil, fmt.Errorf("uds: LOCAL_PEERCRED failed: %w", credErr)
	}
	if pidErr != nil {
		return nil, fmt.Errorf("uds: LOCAL_PEERPID failed: %w", pidErr)
	}
	if xucred == nil || peerPID <= 0 {
		return nil, fmt.Errorf("%w: invalid peer pid %d", ErrUnauthorizedPeer, peerPID)
	}

	if xucred.Ngroups <= 0 {
		return nil, fmt.Errorf("%w: LOCAL_PEERCRED returned zero groups", ErrUnauthorizedPeer)
	}
	gid := xucred.Groups[0]

	return &PeerCred{
		PID: peerPID,
		UID: xucred.Uid,
		GID: gid,
	}, nil
}
