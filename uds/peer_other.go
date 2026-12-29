//go:build !darwin && !linux

package uds

import "net"

func getUnixPeerCred(_ *net.UnixConn) (*PeerCred, error) {
	return nil, ErrUnsupportedPlatform
}
