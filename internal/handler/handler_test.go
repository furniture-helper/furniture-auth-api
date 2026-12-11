package handler

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"furniture-auth-api/internal/service"
	"furniture-auth-api/internal/token"
)

type fakeSvc struct {
	res          service.LoginResult
	err          error
	calls        int
	accessResult service.AccessTokenResult
	accessErr    error
	accessCalls  int
	refreshToken string
	logoutErr    error
	logoutCalls  int
	logoutToken  string
}

func (f *fakeSvc) GoogleLoginURL(state string) string {
	return "https://accounts.example/auth?state=" + state
}
func (f *fakeSvc) HandleGoogleCallback(context.Context, string) (service.LoginResult, error) {
	f.calls++
	return f.res, f.err
}
func (f *fakeSvc) CreateAccessToken(_ context.Context, refreshToken string) (service.AccessTokenResult, error) {
	f.accessCalls++
	f.refreshToken = refreshToken
	return f.accessResult, f.accessErr
}
func (f *fakeSvc) Logout(_ context.Context, refreshToken string) error {
	f.logoutCalls++
	f.logoutToken = refreshToken
	return f.logoutErr
}

func newHandler(s *fakeSvc) http.Handler {
	return newHandlerWithLog(s, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func newHandlerWithLog(s *fakeSvc, log *slog.Logger) http.Handler {
	return New(s, Options{
		FrontendURL:               "https://app.example/",
		RedirectURIAllowedOrigins: []string{"https://app.example", "https://other.example"},
		OIDCIssuer:                "https://api.auth.abc.com",
		JWKSet: token.JWKSet{Keys: []token.JWK{{
			KeyType:   "EC",
			Curve:     "P-256",
			Algorithm: "ES256",
			Use:       "sig",
			KeyID:     token.KeyID,
			X:         "x-coordinate",
			Y:         "y-coordinate",
		}}},
		CookieSecure:    true,
		RefreshTokenTTL: 3600,
	}, log).Routes()
}

func TestOpenIDConfiguration(t *testing.T) {
	rec := callback(newHandler(&fakeSvc{}), "/.well-known/openid-configuration")
	var body struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK ||
		rec.Header().Get("Content-Type") != "application/json" ||
		body.Issuer != "https://api.auth.abc.com" ||
		body.JWKSURI != "https://api.auth.abc.com/.well-known/jwks.json" {
		t.Fatalf("code=%d headers=%v body=%+v", rec.Code, rec.Header(), body)
	}
}

func TestJWKSResponse(t *testing.T) {
	rec := callback(newHandler(&fakeSvc{}), "/.well-known/jwks.json")
	var body token.JWKSet
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	want := token.JWKSet{Keys: []token.JWK{{
		KeyType:   "EC",
		Curve:     "P-256",
		Algorithm: "ES256",
		Use:       "sig",
		KeyID:     token.KeyID,
		X:         "x-coordinate",
		Y:         "y-coordinate",
	}}}
	if rec.Code != http.StatusOK ||
		rec.Header().Get("Content-Type") != "application/json" ||
		!reflect.DeepEqual(body, want) {
		t.Fatalf("code=%d headers=%v body=%+v", rec.Code, rec.Header(), body)
	}
}

func callback(h http.Handler, target string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	for _, cookie := range cookies {
		if cookie == nil {
			continue
		}
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func findCookie(rec *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func TestCallbackSuccess(t *testing.T) {
	s := &fakeSvc{res: service.LoginResult{RefreshToken: "tok"}}
	rec := callback(newHandler(s), "/oauth/google/callback?code=c&state=s", &http.Cookie{Name: stateCookie, Value: "s"})
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "https://app.example/" {
		t.Fatalf("got %d %q", rec.Code, rec.Header().Get("Location"))
	}
	c := findCookie(rec, refreshCookie)
	if c == nil || c.Value != "tok" || !c.HttpOnly || !c.Secure || c.MaxAge != 3600 {
		t.Fatalf("bad refresh cookie: %+v", c)
	}
}

func TestCreateAccessTokenSuccess(t *testing.T) {
	s := &fakeSvc{accessResult: service.AccessTokenResult{Token: "access", ExpiresIn: 15 * time.Minute}}
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", nil)
	req.AddCookie(&http.Cookie{Name: refreshCookie, Value: "refresh"})
	rec := httptest.NewRecorder()
	newHandler(s).ServeHTTP(rec, req)

	var body struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK || s.accessCalls != 1 || s.refreshToken != "refresh" {
		t.Fatalf("code=%d calls=%d refresh=%q", rec.Code, s.accessCalls, s.refreshToken)
	}
	if body.AccessToken != "access" || body.TokenType != "Bearer" || body.ExpiresIn != 900 {
		t.Fatalf("unexpected response: %+v", body)
	}
	if rec.Header().Get("Content-Type") != "application/json" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected response headers: %v", rec.Header())
	}
	if findCookie(rec, refreshCookie) != nil {
		t.Fatal("token exchange unexpectedly changed the refresh cookie")
	}
}

func TestCORSAllowsConfiguredOriginWithCredentials(t *testing.T) {
	s := &fakeSvc{accessResult: service.AccessTokenResult{Token: "access", ExpiresIn: 15 * time.Minute}}
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", nil)
	req.Header.Set("Origin", "https://other.example")
	req.AddCookie(&http.Cookie{Name: refreshCookie, Value: "refresh"})
	rec := httptest.NewRecorder()
	newHandler(s).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK ||
		rec.Header().Get("Access-Control-Allow-Origin") != "https://other.example" ||
		rec.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatalf("code=%d headers=%v", rec.Code, rec.Header())
	}
	if !strings.Contains(strings.Join(rec.Header().Values("Vary"), ", "), "Origin") {
		t.Fatalf("missing Vary: Origin: %v", rec.Header().Values("Vary"))
	}
}

func TestCORSPreflight(t *testing.T) {
	req := httptest.NewRequest(http.MethodOptions, "/oauth/token", nil)
	req.Header.Set("Origin", "https://other.example")
	req.Header.Set("Access-Control-Request-Method", http.MethodPost)
	req.Header.Set("Access-Control-Request-Headers", "content-type")
	rec := httptest.NewRecorder()
	newHandler(&fakeSvc{}).ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent ||
		rec.Header().Get("Access-Control-Allow-Origin") != "https://other.example" ||
		rec.Header().Get("Access-Control-Allow-Credentials") != "true" ||
		rec.Header().Get("Access-Control-Allow-Methods") != "GET, POST, OPTIONS" ||
		rec.Header().Get("Access-Control-Allow-Headers") != "Content-Type" {
		t.Fatalf("code=%d headers=%v", rec.Code, rec.Header())
	}
	vary := strings.Join(rec.Header().Values("Vary"), ", ")
	for _, value := range []string{"Origin", "Access-Control-Request-Method", "Access-Control-Request-Headers"} {
		if !strings.Contains(vary, value) {
			t.Errorf("missing Vary: %s: %v", value, rec.Header().Values("Vary"))
		}
	}
}

func TestCORSDoesNotAllowUntrustedOrigin(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/oauth/google/login", nil)
	req.Header.Set("Origin", "https://evil.example")
	rec := httptest.NewRecorder()
	newHandler(&fakeSvc{}).ServeHTTP(rec, req)

	if rec.Code != http.StatusFound ||
		rec.Header().Get("Access-Control-Allow-Origin") != "" ||
		rec.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("code=%d headers=%v", rec.Code, rec.Header())
	}
}

func TestCreateAccessTokenRejectsMissingCookie(t *testing.T) {
	s := &fakeSvc{}
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", nil)
	rec := httptest.NewRecorder()
	newHandler(s).ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || s.accessCalls != 0 {
		t.Fatalf("code=%d calls=%d", rec.Code, s.accessCalls)
	}
}

func TestCreateAccessTokenRejectsOversizedRefreshCookie(t *testing.T) {
	s := &fakeSvc{}
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", nil)
	req.AddCookie(&http.Cookie{Name: refreshCookie, Value: strings.Repeat("a", maxRefreshTokenLen+1)})
	rec := httptest.NewRecorder()
	newHandler(s).ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || s.accessCalls != 0 {
		t.Fatalf("code=%d calls=%d", rec.Code, s.accessCalls)
	}
}

func TestCreateAccessTokenRejectsInvalidRefreshToken(t *testing.T) {
	s := &fakeSvc{accessErr: service.ErrInvalidRefreshToken}
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", nil)
	req.AddCookie(&http.Cookie{Name: refreshCookie, Value: "invalid"})
	rec := httptest.NewRecorder()
	newHandler(s).ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || strings.Contains(rec.Body.String(), "invalid refresh token") {
		t.Fatalf("got %d %q", rec.Code, rec.Body.String())
	}
}

func TestCreateAccessTokenSanitizesInternalError(t *testing.T) {
	s := &fakeSvc{accessErr: errors.New("secret detail")}
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", nil)
	req.AddCookie(&http.Cookie{Name: refreshCookie, Value: "refresh"})
	rec := httptest.NewRecorder()
	newHandler(s).ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "secret detail") {
		t.Fatalf("got %d %q", rec.Code, rec.Body.String())
	}
}

func TestLogoutRevokesRefreshTokenAndClearsCookie(t *testing.T) {
	s := &fakeSvc{}
	req := httptest.NewRequest(http.MethodPost, "/oauth/logout", nil)
	req.AddCookie(&http.Cookie{Name: refreshCookie, Value: "refresh"})
	rec := httptest.NewRecorder()
	newHandler(s).ServeHTTP(rec, req)

	c := findCookie(rec, refreshCookie)
	if rec.Code != http.StatusNoContent || s.logoutCalls != 1 || s.logoutToken != "refresh" {
		t.Fatalf("code=%d calls=%d token=%q", rec.Code, s.logoutCalls, s.logoutToken)
	}
	if c == nil || c.Value != "" || c.Path != refreshPath || c.MaxAge >= 0 || !c.HttpOnly || !c.Secure {
		t.Fatalf("refresh cookie was not cleared: %+v", c)
	}
}

func TestLogoutIsIdempotentWithoutValidRefreshCookie(t *testing.T) {
	tests := []struct {
		name      string
		cookie    *http.Cookie
		logoutErr error
		wantCalls int
	}{
		{name: "missing cookie"},
		{
			name:      "invalid token",
			cookie:    &http.Cookie{Name: refreshCookie, Value: "invalid"},
			logoutErr: service.ErrInvalidRefreshToken,
			wantCalls: 1,
		},
		{
			name:   "oversized token",
			cookie: &http.Cookie{Name: refreshCookie, Value: strings.Repeat("a", maxRefreshTokenLen+1)},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &fakeSvc{logoutErr: tt.logoutErr}
			req := httptest.NewRequest(http.MethodPost, "/oauth/logout", nil)
			if tt.cookie != nil {
				req.AddCookie(tt.cookie)
			}
			rec := httptest.NewRecorder()
			newHandler(s).ServeHTTP(rec, req)

			c := findCookie(rec, refreshCookie)
			if rec.Code != http.StatusNoContent || s.logoutCalls != tt.wantCalls {
				t.Fatalf("code=%d calls=%d", rec.Code, s.logoutCalls)
			}
			if c == nil || c.MaxAge >= 0 {
				t.Fatalf("refresh cookie was not cleared: %+v", c)
			}
		})
	}
}

func TestLogoutClearsCookieWhenRevocationFails(t *testing.T) {
	s := &fakeSvc{logoutErr: errors.New("storage unavailable")}
	req := httptest.NewRequest(http.MethodPost, "/oauth/logout", nil)
	req.AddCookie(&http.Cookie{Name: refreshCookie, Value: "refresh"})
	rec := httptest.NewRecorder()
	newHandler(s).ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError || findCookie(rec, refreshCookie) == nil {
		t.Fatalf("code=%d cookies=%+v", rec.Code, rec.Result().Cookies())
	}
	if strings.Contains(rec.Body.String(), "storage unavailable") {
		t.Fatalf("internal error leaked: %q", rec.Body.String())
	}
}

func TestCallbackRedirectsToRequestedURI(t *testing.T) {
	s := &fakeSvc{res: service.LoginResult{RefreshToken: "tok"}}
	h := newHandler(s)
	login := callback(h, "/oauth/google/login?redirect_uri=https%3A%2F%2Fother.example%2Faccount%3Fnext%3D%252Fhome")
	state := findCookie(login, stateCookie)
	redirect := findCookie(login, redirectCookie)
	if login.Code != http.StatusFound || state == nil || redirect == nil || !redirect.HttpOnly {
		t.Fatalf("bad login response: code=%d state=%+v redirect=%+v", login.Code, state, redirect)
	}

	rec := callback(h, "/oauth/google/callback?code=c&state="+state.Value, state, redirect)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "https://other.example/account?next=%2Fhome" {
		t.Fatalf("got %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if c := findCookie(rec, redirectCookie); c == nil || c.MaxAge >= 0 {
		t.Fatalf("redirect cookie was not cleared: %+v", c)
	}
}

func TestCallbackRejectsTamperedRedirectCookie(t *testing.T) {
	s := &fakeSvc{}
	redirect := base64.RawURLEncoding.EncodeToString([]byte("https://evil.example/"))
	rec := callback(newHandler(s), "/oauth/google/callback?code=c&state=s",
		&http.Cookie{Name: stateCookie, Value: "s"},
		&http.Cookie{Name: redirectCookie, Value: redirect},
	)
	if rec.Code != http.StatusBadRequest || s.calls != 0 {
		t.Fatalf("code=%d calls=%d", rec.Code, s.calls)
	}
}

func TestCallbackRejections(t *testing.T) {
	good := &http.Cookie{Name: stateCookie, Value: "s"}
	tests := []struct {
		name   string
		target string
		cookie *http.Cookie
		want   int
	}{
		{"provider error", "/oauth/google/callback?error=access_denied", good, http.StatusUnauthorized},
		{"missing code", "/oauth/google/callback?state=s", good, http.StatusBadRequest},
		{"missing state", "/oauth/google/callback?code=c", good, http.StatusBadRequest},
		{"no cookie", "/oauth/google/callback?code=c&state=s", nil, http.StatusBadRequest},
		{"state mismatch", "/oauth/google/callback?code=c&state=x", good, http.StatusBadRequest},
		{"oversized code", "/oauth/google/callback?state=s&code=" + strings.Repeat("a", maxCodeLen+1), good, http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &fakeSvc{}
			rec := callback(newHandler(s), tt.target, tt.cookie)
			redirect := findCookie(rec, redirectCookie)
			if rec.Code != tt.want || s.calls != 0 || findCookie(rec, refreshCookie) != nil || redirect == nil || redirect.MaxAge >= 0 {
				t.Fatalf("code=%d calls=%d", rec.Code, s.calls)
			}
		})
	}
}

func TestCallbackServiceErrorIsSanitized(t *testing.T) {
	s := &fakeSvc{err: errors.New("secret detail")}
	var logs strings.Builder
	log := slog.New(slog.NewTextHandler(&logs, nil))
	rec := callback(newHandlerWithLog(s, log), "/oauth/google/callback?code=c&state=s", &http.Cookie{Name: stateCookie, Value: "s"})
	if rec.Code != http.StatusUnauthorized || strings.Contains(rec.Body.String(), "secret") || findCookie(rec, refreshCookie) != nil {
		t.Fatalf("got %d %q", rec.Code, rec.Body.String())
	}
	if !strings.Contains(logs.String(), "level=ERROR") || !strings.Contains(logs.String(), "secret detail") {
		t.Fatalf("internal callback error was not logged: %q", logs.String())
	}
}

func TestCallbackUnverifiedIdentityIsNotLogged(t *testing.T) {
	s := &fakeSvc{err: service.ErrUnverifiedIdentity}
	var logs strings.Builder
	log := slog.New(slog.NewTextHandler(&logs, nil))
	rec := callback(newHandlerWithLog(s, log), "/oauth/google/callback?code=c&state=s", &http.Cookie{Name: stateCookie, Value: "s"})
	if rec.Code != http.StatusUnauthorized || logs.Len() != 0 {
		t.Fatalf("code=%d logs=%q", rec.Code, logs.String())
	}
}

func TestLoginSetsStateAndRedirects(t *testing.T) {
	rec := callback(newHandler(&fakeSvc{}), "/oauth/google/login", nil)
	c := findCookie(rec, stateCookie)
	if rec.Code != http.StatusFound || c == nil || !c.HttpOnly || !strings.HasSuffix(rec.Header().Get("Location"), c.Value) {
		t.Fatalf("got %d %+v", rec.Code, c)
	}
}

func TestLoginRejectsInvalidRedirectURI(t *testing.T) {
	for _, target := range []string{
		"/oauth/google/login?redirect_uri=https%3A%2F%2Fevil.example%2F",
		"/oauth/google/login?redirect_uri=%2Frelative",
		"/oauth/google/login?redirect_uri=https%3A%2F%2Fother.example%2F%23fragment",
		"/oauth/google/login?redirect_uri=https%3A%2F%2Fother.example%2F&redirect_uri=https%3A%2F%2Fapp.example%2F",
		"/oauth/google/login?redirect_uri=https%3A%2F%2Fother.example%40evil.example%2F",
		"/oauth/google/login?redirect_uri=https%3A%2F%2Fother.example%5C%40evil.example%2F",
	} {
		t.Run(target, func(t *testing.T) {
			rec := callback(newHandler(&fakeSvc{}), target)
			if rec.Code != http.StatusBadRequest || findCookie(rec, stateCookie) != nil {
				t.Fatalf("got %d with cookies %+v", rec.Code, rec.Result().Cookies())
			}
		})
	}
}
