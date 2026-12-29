//go:build !unix

package auditlog

const (
	noFollowOpenFlag = 0
	nonBlockOpenFlag = 0
)
