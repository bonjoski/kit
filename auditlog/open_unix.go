//go:build unix

package auditlog

import "syscall"

const (
	noFollowOpenFlag = syscall.O_NOFOLLOW
	nonBlockOpenFlag = syscall.O_NONBLOCK
)
