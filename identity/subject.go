package identity

import (
	"context"
	"errors"
	"maps"
	"slices"
	"time"
)

// ErrUnauthenticated is returned by RequireSubject when no Subject is attached to ctx.
var ErrUnauthenticated = errors.New("identity: unauthenticated context")

type subjectContextKey struct{}

// Subject represents an authenticated principal propagated via context.Context.
type Subject struct {
	ID         string
	SPIFFEID   *SPIFFEID
	AuthMethod string
	Roles      []string
	Scopes     []string
	Attributes map[string]string
	IssuedAt   time.Time
	ExpiresAt  time.Time
}

// Clone returns a deep defensive copy of s so callers cannot mutate shared context state.
func (s *Subject) Clone() *Subject {
	if s == nil {
		return nil
	}
	cp := &Subject{
		ID:         s.ID,
		AuthMethod: s.AuthMethod,
		Roles:      slices.Clone(s.Roles),
		Scopes:     slices.Clone(s.Scopes),
		IssuedAt:   s.IssuedAt,
		ExpiresAt:  s.ExpiresAt,
	}
	if s.SPIFFEID != nil {
		idCopy := *s.SPIFFEID
		cp.SPIFFEID = &idCopy
	}
	if s.Attributes != nil {
		cp.Attributes = maps.Clone(s.Attributes)
	}
	return cp
}

// HasScope reports whether s carries scope.
func (s *Subject) HasScope(scope string) bool {
	if s == nil || scope == "" {
		return false
	}
	return slices.Contains(s.Scopes, scope)
}

// HasRole reports whether s carries role.
func (s *Subject) HasRole(role string) bool {
	if s == nil || role == "" {
		return false
	}
	return slices.Contains(s.Roles, role)
}

// IsExpired reports whether s has an ExpiresAt set and now is at or after ExpiresAt.
func (s *Subject) IsExpired(now time.Time) bool {
	if s == nil || s.ExpiresAt.IsZero() {
		return false
	}
	return !now.Before(s.ExpiresAt)
}

// WithSubject attaches a defensive clone of sub to ctx.
func WithSubject(ctx context.Context, sub *Subject) context.Context {
	if ctx == nil || sub == nil {
		return ctx
	}
	return context.WithValue(ctx, subjectContextKey{}, sub.Clone())
}

// SubjectFromContext returns a defensive clone of the Subject attached to ctx, if any.
func SubjectFromContext(ctx context.Context) (*Subject, bool) {
	if ctx == nil {
		return nil, false
	}
	sub, ok := ctx.Value(subjectContextKey{}).(*Subject)
	if !ok || sub == nil {
		return nil, false
	}
	return sub.Clone(), true
}

// RequireSubject extracts the Subject from ctx or fails closed with ErrUnauthenticated.
func RequireSubject(ctx context.Context) (*Subject, error) {
	sub, ok := SubjectFromContext(ctx)
	if !ok {
		return nil, ErrUnauthenticated
	}
	return sub, nil
}
