// Package token issues signed access and refresh tokens.
package token

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"time"

	"furniture-auth-api/internal/domain"

	"github.com/golang-jwt/jwt/v5"
)

// AccessTokenTTL is the fixed lifetime of issued access tokens.
const AccessTokenTTL = 15 * time.Minute

// KeyID identifies the signing key published by the JWKS endpoint.
const KeyID = "key-2026-01"

// Issuer creates ES256-signed JWT access and refresh tokens.
type Issuer struct {
	privateKey *ecdsa.PrivateKey
	publicKey  *ecdsa.PublicKey
	ttl        time.Duration
	issuer     string
	now        func() time.Time
}

func NewIssuer(privateKey *ecdsa.PrivateKey, ttl time.Duration, issuer string) *Issuer {
	return &Issuer{
		privateKey: privateKey,
		publicKey:  &privateKey.PublicKey,
		ttl:        ttl,
		issuer:     issuer,
		now:        time.Now,
	}
}

// JWK is a JSON Web Key used to publish an ES256 verification key.
type JWK struct {
	KeyType   string `json:"kty"`
	Curve     string `json:"crv"`
	Algorithm string `json:"alg"`
	Use       string `json:"use"`
	KeyID     string `json:"kid"`
	X         string `json:"x"`
	Y         string `json:"y"`
}

// JWKSet is the JSON Web Key Set published by the issuer.
type JWKSet struct {
	Keys []JWK `json:"keys"`
}

// PublicJWKS returns the public P-256 key corresponding to the signing key.
func (i *Issuer) PublicJWKS() JWKSet {
	const coordinateSize = 32
	x := make([]byte, coordinateSize)
	y := make([]byte, coordinateSize)
	i.publicKey.X.FillBytes(x)
	i.publicKey.Y.FillBytes(y)

	return JWKSet{Keys: []JWK{{
		KeyType:   "EC",
		Curve:     "P-256",
		Algorithm: "ES256",
		Use:       "sig",
		KeyID:     KeyID,
		X:         base64.RawURLEncoding.EncodeToString(x),
		Y:         base64.RawURLEncoding.EncodeToString(y),
	}}}
}

// ParsePrivateKey parses a PEM-encoded ECDSA P-256 private key in PKCS#8 or SEC1 format.
func ParsePrivateKey(encoded []byte) (*ecdsa.PrivateKey, error) {
	block, rest := pem.Decode(encoded)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("invalid PEM private key")
	}

	var (
		parsed any
		err    error
	)
	switch block.Type {
	case "PRIVATE KEY":
		parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		parsed, err = x509.ParseECPrivateKey(block.Bytes)
	default:
		return nil, fmt.Errorf("unsupported PEM private key type %q", block.Type)
	}
	if err != nil {
		return nil, fmt.Errorf("parse PEM private key: %w", err)
	}

	privateKey, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("private key must be ECDSA")
	}
	if privateKey.Curve.Params().Name != elliptic.P256().Params().Name {
		return nil, fmt.Errorf("private key must use the P-256 curve")
	}
	if privateKey.D == nil || privateKey.D.Sign() <= 0 ||
		privateKey.D.Cmp(privateKey.Curve.Params().N) >= 0 ||
		privateKey.X == nil || privateKey.Y == nil ||
		!privateKey.Curve.IsOnCurve(privateKey.X, privateKey.Y) {
		return nil, fmt.Errorf("invalid ECDSA private key")
	}
	return privateKey, nil
}

// IssueRefreshToken returns a signed token for the user ID.
func (i *Issuer) IssueRefreshToken(user domain.User) (string, error) {
	s, err := i.issueToken(user, "refresh", i.ttl)
	if err != nil {
		return "", fmt.Errorf("sign refresh token: %w", err)
	}
	return s, nil
}

// IssueAccessToken returns a signed access token and its lifetime.
func (i *Issuer) IssueAccessToken(user domain.User) (string, time.Duration, error) {
	s, err := i.issueToken(user, "access", AccessTokenTTL)
	if err != nil {
		return "", 0, fmt.Errorf("sign access token: %w", err)
	}
	return s, AccessTokenTTL, nil
}

type claims struct {
	Email string `json:"email"`
	Role  string `json:"role"`
	jwt.RegisteredClaims
}

func (i *Issuer) issueToken(user domain.User, audience string, ttl time.Duration) (string, error) {
	if user.ID == "" || user.Email == "" || user.Role == "" {
		return "", fmt.Errorf("user ID, email, and role are required")
	}

	now := i.now()
	tokenClaims := claims{
		Email: user.Email,
		Role:  user.Role,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    i.issuer,
			Subject:   user.ID,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
			Audience:  jwt.ClaimStrings{audience},
		},
	}
	signedToken := jwt.NewWithClaims(jwt.SigningMethodES256, tokenClaims)
	signedToken.Header["kid"] = KeyID
	s, err := signedToken.SignedString(i.privateKey)
	if err != nil {
		return "", err
	}
	return s, nil
}

// ParseRefreshToken validates a token and returns its user claims and expiry.
func (i *Issuer) ParseRefreshToken(s string) (domain.User, time.Time, error) {
	var tokenClaims claims
	_, err := jwt.ParseWithClaims(s, &tokenClaims, func(*jwt.Token) (any, error) { return i.publicKey, nil },
		jwt.WithValidMethods([]string{"ES256"}), jwt.WithIssuer(i.issuer), jwt.WithAudience("refresh"), jwt.WithExpirationRequired(), jwt.WithTimeFunc(i.now))
	if err != nil {
		return domain.User{}, time.Time{}, fmt.Errorf("parse refresh token: %w", err)
	}
	if tokenClaims.Subject == "" || tokenClaims.Email == "" || tokenClaims.Role == "" || tokenClaims.ExpiresAt == nil {
		return domain.User{}, time.Time{}, fmt.Errorf("parse refresh token: missing required claims")
	}
	return domain.User{
		ID:    tokenClaims.Subject,
		Email: tokenClaims.Email,
		Role:  tokenClaims.Role,
	}, tokenClaims.ExpiresAt.Time, nil
}
