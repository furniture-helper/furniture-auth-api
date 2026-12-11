package memory

import (
	"context"
	"crypto/sha256"
	"sync"
	"time"
)

// RefreshTokenRevocations is a concurrency-safe, process-local refresh-token store.
type RefreshTokenRevocations struct {
	mu          sync.Mutex
	tokens      map[[sha256.Size]byte]refreshToken
	nextCleanup time.Time
}

type refreshToken struct {
	expiresAt time.Time
	revoked   bool
}

func NewRefreshTokenRevocations() *RefreshTokenRevocations {
	return &RefreshTokenRevocations{tokens: make(map[[sha256.Size]byte]refreshToken)}
}

func (r *RefreshTokenRevocations) Register(ctx context.Context, fingerprint [sha256.Size]byte, _ string, expiresAt time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cleanupExpired(now)
	if expiresAt.After(now) {
		r.tokens[fingerprint] = refreshToken{expiresAt: expiresAt}
	}
	return nil
}

func (r *RefreshTokenRevocations) Revoke(ctx context.Context, fingerprint [sha256.Size]byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cleanupExpired(now)
	if token, ok := r.tokens[fingerprint]; ok {
		token.revoked = true
		r.tokens[fingerprint] = token
	}
	return nil
}

func (r *RefreshTokenRevocations) IsActive(ctx context.Context, fingerprint [sha256.Size]byte) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}

	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cleanupExpired(now)
	token, ok := r.tokens[fingerprint]
	return ok && !token.revoked && token.expiresAt.After(now), nil
}

func (r *RefreshTokenRevocations) cleanupExpired(now time.Time) {
	if now.Before(r.nextCleanup) {
		return
	}
	for fingerprint, token := range r.tokens {
		if !token.expiresAt.After(now) {
			delete(r.tokens, fingerprint)
		}
	}
	r.nextCleanup = now.Add(time.Minute)
}
