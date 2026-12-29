//go:build !unix

package fsconfine

const (
	nonBlockOpenFlag = 0
	noFollowOpenFlag = 0
	dirOpenFlag      = 0
)
