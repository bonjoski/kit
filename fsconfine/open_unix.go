//go:build unix

package fsconfine

import "syscall"

const (
	nonBlockOpenFlag = syscall.O_NONBLOCK
	noFollowOpenFlag = syscall.O_NOFOLLOW
	dirOpenFlag      = syscall.O_DIRECTORY
)
