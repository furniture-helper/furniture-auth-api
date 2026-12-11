package token

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	"furniture-auth-api/internal/domain"

	"github.com/golang-jwt/jwt/v5"
)

func TestIssueRefreshAndAccessTokensHaveSeparateAudiences(t *testing.T) {
	issuer := newTestIssuer(t, time.Hour)
	now := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	issuer.now = func() time.Time { return now }
	user := domain.User{ID: "user-1", Email: "user@example.com", Role: domain.RoleUser}

	refresh, err := issuer.IssueRefreshToken(user)
	if err != nil {
		t.Fatal(err)
	}
	if parsedUser, expiresAt, err := issuer.ParseRefreshToken(refresh); err != nil || parsedUser.ID != user.ID || parsedUser.Email != user.Email || parsedUser.Role != user.Role || !expiresAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("ParseRefreshToken() = %+v, %v, %v", parsedUser, expiresAt, err)
	}

	access, ttl, err := issuer.IssueAccessToken(user)
	if err != nil {
		t.Fatal(err)
	}
	if ttl != 15*time.Minute {
		t.Fatalf("access token lifetime = %s, want 15m", ttl)
	}
	if _, _, err := issuer.ParseRefreshToken(access); err == nil {
		t.Fatal("ParseRefreshToken accepted an access token")
	}

	var accessClaims claims
	_, err = jwt.ParseWithClaims(access, &accessClaims, func(*jwt.Token) (any, error) {
		return issuer.publicKey, nil
	}, jwt.WithValidMethods([]string{"ES256"}), jwt.WithAudience("access"), jwt.WithTimeFunc(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("parse access token: %v", err)
	}
	if accessClaims.Subject != user.ID || accessClaims.Email != user.Email || accessClaims.Role != user.Role || !accessClaims.ExpiresAt.Time.Equal(now.Add(15*time.Minute)) {
		t.Fatalf("unexpected access claims: %+v", accessClaims)
	}
}

func TestParseRefreshTokenRejectsMissingSubject(t *testing.T) {
	issuer := newTestIssuer(t, time.Hour)
	token, err := jwt.NewWithClaims(jwt.SigningMethodES256, claims{
		Email: "user@example.com",
		Role:  domain.RoleUser,
		RegisteredClaims: jwt.RegisteredClaims{
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
			Audience:  jwt.ClaimStrings{"refresh"},
		},
	}).SignedString(issuer.privateKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := issuer.ParseRefreshToken(token); err == nil {
		t.Fatal("ParseRefreshToken accepted a token without a subject")
	}
}

func TestIssuerRejectsMissingEmailOrRole(t *testing.T) {
	issuer := newTestIssuer(t, time.Hour)
	for _, user := range []domain.User{
		{ID: "user-1", Role: domain.RoleUser},
		{ID: "user-1", Email: "user@example.com"},
	} {
		if _, err := issuer.IssueRefreshToken(user); err == nil {
			t.Fatalf("IssueRefreshToken(%+v) succeeded without required identity claims", user)
		}
	}
}

func TestParseRefreshTokenRejectsExpiredToken(t *testing.T) {
	issuer := newTestIssuer(t, time.Hour)
	now := time.Now().UTC()
	issuer.now = func() time.Time { return now }
	token, err := issuer.IssueRefreshToken(domain.User{
		ID: "user-1", Email: "user@example.com", Role: domain.RoleUser,
	})
	if err != nil {
		t.Fatal(err)
	}

	issuer.now = func() time.Time { return now.Add(time.Hour) }
	if _, _, err := issuer.ParseRefreshToken(token); err == nil {
		t.Fatal("ParseRefreshToken accepted an expired token")
	}
}

func TestParseRefreshTokenRejectsHS256Token(t *testing.T) {
	issuer := newTestIssuer(t, time.Hour)
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims{
		Email: "user@example.com",
		Role:  domain.RoleUser,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "user-1",
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
			Audience:  jwt.ClaimStrings{"refresh"},
		},
	}).SignedString([]byte("legacy-hmac-secret"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := issuer.ParseRefreshToken(token); err == nil {
		t.Fatal("ParseRefreshToken accepted an HS256 token")
	}
}

func TestParsePrivateKey(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParsePrivateKey(pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: encoded,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Curve.Params().Name != elliptic.P256().Params().Name || parsed.D.Cmp(privateKey.D) != 0 {
		t.Fatal("ParsePrivateKey returned a different key")
	}

	sec1, err := x509.MarshalECPrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePrivateKey(pem.EncodeToMemory(&pem.Block{
		Type:  "EC PRIVATE KEY",
		Bytes: sec1,
	})); err != nil {
		t.Fatalf("ParsePrivateKey rejected SEC1 key: %v", err)
	}

	otherCurveKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherCurveEncoded, err := x509.MarshalPKCS8PrivateKey(otherCurveKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePrivateKey(pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: otherCurveEncoded,
	})); err == nil {
		t.Fatal("ParsePrivateKey accepted a non-P-256 key")
	}

	if _, err := ParsePrivateKey([]byte("not a PEM key")); err == nil {
		t.Fatal("ParsePrivateKey accepted malformed PEM")
	}
}

func newTestIssuer(t *testing.T, ttl time.Duration) *Issuer {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return NewIssuer(privateKey, ttl)
}
