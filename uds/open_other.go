//go:build !unix

package uds

import "os"

const (
	noFollowOpenFlag = 0
	nonBlockOpenFlag = 0
	dirOpenFlag      = 0
)

func isSharedSystemDir(_ string) bool {
	return false
}

func verifyDirOwnedAnd0700(_ *os.Root, _ string, _ os.FileInfo) error {
	return nil
}

func isConnRefused(_ error) bool {
	return false
}
