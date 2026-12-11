// Package service contains authentication business rules.
package service

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"furniture-auth-api/internal/domain"
)

// ErrUnverifiedIdentity is returned when Google does not vouch for the identity.
var ErrUnverifiedIdentity = errors.New("google identity is not verified")

// ErrInvalidRefreshToken is returned when a refresh token cannot authenticate a user.
var ErrInvalidRefreshToken = errors.New("invalid refresh token")

// GoogleProfile is the identity returned by Google.
type GoogleProfile struct {
	Subject       string
	Email         string
	EmailVerified bool
	Name          string
}

type GoogleClient interface {
	AuthCodeURL(state string) string
	Exchange(ctx context.Context, code string) (GoogleProfile, error)
}

type UserRepository interface {
	FindByEmail(ctx context.Context, email string) (domain.User, bool, error)
	Create(ctx context.Context, u domain.User) (domain.User, error)
}

type TokenIssuer interface {
	IssueRefreshToken(user domain.User) (string, error)
	ParseRefreshToken(token string) (domain.User, time.Time, error)
	IssueAccessToken(user domain.User) (string, time.Duration, error)
}

type RefreshTokenRepository interface {
	Register(ctx context.Context, fingerprint [sha256.Size]byte, userID string, expiresAt time.Time) error
	Revoke(ctx context.Context, fingerprint [sha256.Size]byte) error
	IsActive(ctx context.Context, fingerprint [sha256.Size]byte) (bool, error)
}

// LoginResult is the outcome of a successful Google login.
type LoginResult struct {
	User         domain.User
	RefreshToken string
}

// AccessTokenResult is the outcome of exchanging a refresh token.
type AccessTokenResult struct {
	Token     string
	ExpiresIn time.Duration
}

type AuthService struct {
	google    GoogleClient
	users     UserRepository
	tokens    TokenIssuer
	refreshes RefreshTokenRepository
}

func NewAuthService(g GoogleClient, u UserRepository, t TokenIssuer, refreshes RefreshTokenRepository) *AuthService {
	return &AuthService{google: g, users: u, tokens: t, refreshes: refreshes}
}

// GoogleLoginURL returns the consent URL for the given anti-CSRF state.
func (s *AuthService) GoogleLoginURL(state string) string { return s.google.AuthCodeURL(state) }

// HandleGoogleCallback completes the OAuth flow: it exchanges the code,
// creates the user on first login and issues a refresh token.
func (s *AuthService) HandleGoogleCallback(ctx context.Context, code string) (LoginResult, error) {
	p, err := s.google.Exchange(ctx, code)
	if err != nil {
		return LoginResult{}, fmt.Errorf("google exchange: %w", err)
	}

	if p.Subject == "" || p.Email == "" || !p.EmailVerified {
		return LoginResult{}, ErrUnverifiedIdentity
	}

	u, found, err := s.users.FindByEmail(ctx, p.Email)
	if err != nil {
		return LoginResult{}, fmt.Errorf("find user: %w", err)
	}
	if !found {
		u, err = s.users.Create(ctx, domain.User{
			Email: p.Email,
			Role:  domain.RoleUser,
			Name:  p.Name,
		})
		if err != nil {
			return LoginResult{}, fmt.Errorf("create user: %w", err)
		}
	}
	if u.Role == "" {
		u.Role = domain.RoleUser
	}

	tok, err := s.tokens.IssueRefreshToken(u)
	if err != nil {
		return LoginResult{}, fmt.Errorf("issue token: %w", err)
	}
	tokenUser, expiresAt, err := s.tokens.ParseRefreshToken(tok)
	if err != nil {
		return LoginResult{}, fmt.Errorf("parse issued refresh token: %w", err)
	}
	if tokenUser.ID != u.ID || tokenUser.Email != u.Email || tokenUser.Role != u.Role {
		return LoginResult{}, errors.New("issued refresh token claims do not match the authenticated user")
	}
	if err := s.refreshes.Register(ctx, sha256.Sum256([]byte(tok)), u.ID, expiresAt); err != nil {
		return LoginResult{}, fmt.Errorf("store refresh token: %w", err)
	}

	return LoginResult{User: u, RefreshToken: tok}, nil
}

// CreateAccessToken validates a refresh token and issues a short-lived access token.
func (s *AuthService) CreateAccessToken(ctx context.Context, refreshToken string) (AccessTokenResult, error) {
	if err := ctx.Err(); err != nil {
		return AccessTokenResult{}, err
	}

	user, _, err := s.tokens.ParseRefreshToken(refreshToken)
	if err != nil || user.ID == "" || user.Email == "" || user.Role == "" {
		if err != nil {
			return AccessTokenResult{}, fmt.Errorf("%w: %v", ErrInvalidRefreshToken, err)
		}
		return AccessTokenResult{}, ErrInvalidRefreshToken
	}

	active, err := s.refreshes.IsActive(ctx, sha256.Sum256([]byte(refreshToken)))
	if err != nil {
		return AccessTokenResult{}, fmt.Errorf("check refresh token: %w", err)
	}
	if !active {
		return AccessTokenResult{}, ErrInvalidRefreshToken
	}

	token, expiresIn, err := s.tokens.IssueAccessToken(user)
	if err != nil {
		return AccessTokenResult{}, fmt.Errorf("issue access token: %w", err)
	}

	return AccessTokenResult{Token: token, ExpiresIn: expiresIn}, nil
}

// Logout revokes a valid refresh token until it expires.
func (s *AuthService) Logout(ctx context.Context, refreshToken string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	_, _, err := s.tokens.ParseRefreshToken(refreshToken)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidRefreshToken, err)
	}
	if err := s.refreshes.Revoke(ctx, sha256.Sum256([]byte(refreshToken))); err != nil {
		return fmt.Errorf("revoke refresh token: %w", err)
	}
	return nil
}
