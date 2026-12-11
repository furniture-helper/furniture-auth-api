// Package memory provides in-memory repositories, intended until PostgreSQL is added.
package memory

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"

	"furniture-auth-api/internal/domain"
)

// UserRepository is a concurrency-safe in-memory user store.
type UserRepository struct {
	mu      sync.RWMutex
	byEmail map[string]domain.User
}

func NewUserRepository() *UserRepository {
	return &UserRepository{byEmail: make(map[string]domain.User)}
}

// FindByEmail returns the user and whether it exists.
func (r *UserRepository) FindByEmail(ctx context.Context, email string) (domain.User, bool, error) {
	if err := ctx.Err(); err != nil {
		return domain.User{}, false, err
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	u, ok := r.byEmail[email]
	return u, ok, nil
}

// Create stores a new user, assigning its ID and creation time.
// If a user with the same email exists, that user is returned.
func (r *UserRepository) Create(ctx context.Context, u domain.User) (domain.User, error) {
	if err := ctx.Err(); err != nil {
		return domain.User{}, err
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return domain.User{}, err
	}
	u.ID = hex.EncodeToString(b[:])
	u.CreatedAt = time.Now().UTC()
	r.mu.Lock()
	defer r.mu.Unlock()
	if existing, ok := r.byEmail[u.Email]; ok {
		return existing, nil
	}
	r.byEmail[u.Email] = u
	return u, nil
}
