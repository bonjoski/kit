//go:build unix

package integrity

import "syscall"

const (
	noFollowOpenFlag = syscall.O_NOFOLLOW
	nonBlockOpenFlag = syscall.O_NONBLOCK
)
