package service

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"furniture-auth-api/internal/domain"
	"furniture-auth-api/internal/repository/memory"
)

type fakeGoogle struct {
	p   GoogleProfile
	err error
}

func (f fakeGoogle) AuthCodeURL(s string) string { return s }
func (f fakeGoogle) Exchange(context.Context, string) (GoogleProfile, error) {
	return f.p, f.err
}

type fakeTokens struct {
	refreshUser   domain.User
	issuedRefresh domain.User
	issuedAccess  domain.User
	parseErr      error
	accessToken   string
	accessTTL     time.Duration
	accessErr     error
}

func (f *fakeTokens) IssueRefreshToken(user domain.User) (string, error) {
	f.issuedRefresh = user
	f.refreshUser = user
	return "t-" + user.ID, nil
}
func (f *fakeTokens) ParseRefreshToken(string) (domain.User, time.Time, error) {
	if f.parseErr != nil {
		return domain.User{}, time.Time{}, f.parseErr
	}
	if f.refreshUser.ID == "" {
		f.refreshUser = domain.User{ID: "user-1", Email: "user@example.com", Role: domain.RoleUser}
	}
	return f.refreshUser, time.Now().Add(time.Hour), nil
}
func (f *fakeTokens) IssueAccessToken(user domain.User) (string, time.Duration, error) {
	f.issuedAccess = user
	return f.accessToken, f.accessTTL, f.accessErr
}

type failingRevocations struct{ err error }

func (f failingRevocations) Register(context.Context, [sha256.Size]byte, string, time.Time) error {
	return f.err
}
func (f failingRevocations) Revoke(context.Context, [sha256.Size]byte) error {
	return f.err
}
func (f failingRevocations) IsActive(context.Context, [sha256.Size]byte) (bool, error) {
	return false, f.err
}

func TestCallbackCreatesThenReusesUser(t *testing.T) {
	repo := memory.NewUserRepository()
	refreshes := memory.NewRefreshTokenRevocations()
	tokens := &fakeTokens{}
	svc := NewAuthService(fakeGoogle{p: GoogleProfile{Subject: "g1", Email: "a@b.c", EmailVerified: true}}, repo, tokens, refreshes)
	r1, err := svc.HandleGoogleCallback(context.Background(), "code")
	if err != nil || r1.User.ID == "" || r1.User.Role != domain.RoleUser || r1.RefreshToken != "t-"+r1.User.ID ||
		tokens.issuedRefresh.Email != r1.User.Email || tokens.issuedRefresh.Role != domain.RoleUser {
		t.Fatalf("first: %+v %v", r1, err)
	}
	active, err := refreshes.IsActive(context.Background(), sha256.Sum256([]byte(r1.RefreshToken)))
	if err != nil || !active {
		t.Fatalf("callback did not register the refresh token: active=%v err=%v", active, err)
	}
	r2, err := svc.HandleGoogleCallback(context.Background(), "code")
	if err != nil || r2.User.ID != r1.User.ID || r2.User.Role != domain.RoleUser || tokens.issuedRefresh.Role != domain.RoleUser {
		t.Fatalf("second: %+v %v", r2, err)
	}
}

func TestCallbackDefaultsRoleForExistingUser(t *testing.T) {
	repo := memory.NewUserRepository()
	existing, err := repo.Create(context.Background(), domain.User{
		Email: "a@b.c",
	})
	if err != nil {
		t.Fatal(err)
	}

	tokens := &fakeTokens{}
	svc := NewAuthService(
		fakeGoogle{p: GoogleProfile{Subject: "g1", Email: "a@b.c", EmailVerified: true}},
		repo,
		tokens,
		memory.NewRefreshTokenRevocations(),
	)
	result, err := svc.HandleGoogleCallback(context.Background(), "code")
	if err != nil {
		t.Fatal(err)
	}
	if result.User.ID != existing.ID || result.User.Role != domain.RoleUser || tokens.issuedRefresh.Role != domain.RoleUser {
		t.Fatalf("callback did not assign the default role: user=%+v refresh=%+v", result.User, tokens.issuedRefresh)
	}
}

func TestCallbackRejectsUnverified(t *testing.T) {
	svc := NewAuthService(fakeGoogle{p: GoogleProfile{Subject: "g1", Email: "a@b.c"}}, memory.NewUserRepository(), &fakeTokens{}, memory.NewRefreshTokenRevocations())
	if _, err := svc.HandleGoogleCallback(context.Background(), "c"); !errors.Is(err, ErrUnverifiedIdentity) {
		t.Fatalf("got %v", err)
	}
}

func TestCallbackWrapsExchangeError(t *testing.T) {
	boom := errors.New("boom")
	svc := NewAuthService(fakeGoogle{err: boom}, memory.NewUserRepository(), &fakeTokens{}, memory.NewRefreshTokenRevocations())
	if _, err := svc.HandleGoogleCallback(context.Background(), "c"); !errors.Is(err, boom) {
		t.Fatalf("got %v", err)
	}
}

func TestCreateAccessTokenValidatesRefreshAndIssuesAccessToken(t *testing.T) {
	user := domain.User{ID: "user-42", Email: "user@example.com", Role: domain.RoleUser}
	tokens := &fakeTokens{refreshUser: user, accessToken: "access", accessTTL: 15 * time.Minute}
	revocations := memory.NewRefreshTokenRevocations()
	if err := revocations.Register(context.Background(), sha256.Sum256([]byte("refresh")), user.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	svc := NewAuthService(fakeGoogle{}, memory.NewUserRepository(), tokens, revocations)
	result, err := svc.CreateAccessToken(context.Background(), "refresh")
	if err != nil || result.Token != "access" || result.ExpiresIn != 15*time.Minute || tokens.issuedAccess != user {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}

func TestCreateAccessTokenRejectsUnregisteredRefreshToken(t *testing.T) {
	tokens := &fakeTokens{
		refreshUser: domain.User{ID: "user-42", Email: "user@example.com", Role: domain.RoleUser},
	}
	svc := NewAuthService(fakeGoogle{}, memory.NewUserRepository(), tokens, memory.NewRefreshTokenRevocations())
	if _, err := svc.CreateAccessToken(context.Background(), "refresh"); !errors.Is(err, ErrInvalidRefreshToken) {
		t.Fatalf("got %v", err)
	}
}

func TestCallbackReturnsErrorWhenRefreshTokenCannotBeStored(t *testing.T) {
	boom := errors.New("storage unavailable")
	svc := NewAuthService(
		fakeGoogle{p: GoogleProfile{Subject: "g1", Email: "a@b.c", EmailVerified: true}},
		memory.NewUserRepository(),
		&fakeTokens{},
		failingRevocations{err: boom},
	)
	if _, err := svc.HandleGoogleCallback(context.Background(), "code"); !errors.Is(err, boom) {
		t.Fatalf("got %v", err)
	}
}

func TestCreateAccessTokenRejectsInvalidRefreshToken(t *testing.T) {
	svc := NewAuthService(
		fakeGoogle{},
		memory.NewUserRepository(),
		&fakeTokens{parseErr: errors.New("expired")},
		memory.NewRefreshTokenRevocations(),
	)
	if _, err := svc.CreateAccessToken(context.Background(), "refresh"); !errors.Is(err, ErrInvalidRefreshToken) {
		t.Fatalf("got %v", err)
	}
}

func TestCreateAccessTokenWrapsIssuanceError(t *testing.T) {
	boom := errors.New("signing failed")
	tokens := &fakeTokens{refreshUser: domain.User{ID: "user-1", Email: "user@example.com", Role: domain.RoleUser}, accessErr: boom}
	revocations := memory.NewRefreshTokenRevocations()
	if err := revocations.Register(context.Background(), sha256.Sum256([]byte("refresh")), "user-1", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	svc := NewAuthService(
		fakeGoogle{},
		memory.NewUserRepository(),
		tokens,
		revocations,
	)
	if _, err := svc.CreateAccessToken(context.Background(), "refresh"); !errors.Is(err, boom) {
		t.Fatalf("got %v", err)
	}
}

func TestLogoutRevokesRefreshTokenForAccessTokenExchange(t *testing.T) {
	revocations := memory.NewRefreshTokenRevocations()
	if err := revocations.Register(context.Background(), sha256.Sum256([]byte("refresh")), "user-1", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	svc := NewAuthService(fakeGoogle{}, memory.NewUserRepository(), &fakeTokens{}, revocations)

	if err := svc.Logout(context.Background(), "refresh"); err != nil {
		t.Fatalf("Logout() error = %v", err)
	}
	if _, err := svc.CreateAccessToken(context.Background(), "refresh"); !errors.Is(err, ErrInvalidRefreshToken) {
		t.Fatalf("CreateAccessToken() error = %v, want invalid refresh token", err)
	}
}

func TestLogoutReportsRevocationStoreError(t *testing.T) {
	boom := errors.New("storage unavailable")
	svc := NewAuthService(fakeGoogle{}, memory.NewUserRepository(), &fakeTokens{}, failingRevocations{err: boom})

	if err := svc.Logout(context.Background(), "refresh"); !errors.Is(err, boom) {
		t.Fatalf("Logout() error = %v, want %v", err, boom)
	}
}

func TestCreateAccessTokenReportsRevocationStoreError(t *testing.T) {
	boom := errors.New("storage unavailable")
	svc := NewAuthService(fakeGoogle{}, memory.NewUserRepository(), &fakeTokens{}, failingRevocations{err: boom})

	if _, err := svc.CreateAccessToken(context.Background(), "refresh"); !errors.Is(err, boom) {
		t.Fatalf("CreateAccessToken() error = %v, want %v", err, boom)
	}
}

var _ UserRepository = (*memory.UserRepository)(nil)
var _ = domain.User{}
