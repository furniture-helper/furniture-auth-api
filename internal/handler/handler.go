// Package handler adapts HTTP requests to the auth service.
package handler

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"

	"furniture-auth-api/internal/redirecturi"
	"furniture-auth-api/internal/service"
	"furniture-auth-api/internal/token"
)

const (
	stateCookie        = "oauth_state"
	redirectCookie     = "oauth_redirect"
	refreshCookie      = "refresh_token"
	statePath          = "/oauth/google"
	refreshPath        = "/oauth"
	maxCodeLen         = 2048
	maxStateLen        = 256
	maxRefreshTokenLen = 4096
)

// AuthService is the service behavior the handlers depend on.
type AuthService interface {
	GoogleLoginURL(state string) string
	HandleGoogleCallback(ctx context.Context, code string) (service.LoginResult, error)
	CreateAccessToken(ctx context.Context, refreshToken string) (service.AccessTokenResult, error)
	Logout(ctx context.Context, refreshToken string) error
}

// Options configures cookie and redirect behavior.
type Options struct {
	FrontendURL               string
	RedirectURIAllowedOrigins []string
	OIDCIssuer                string
	JWKSet                    token.JWKSet
	CookieSecure              bool
	RefreshTokenTTL           int // seconds
}

// Handler serves the auth routes.
type Handler struct {
	svc AuthService
	opt Options
	log *slog.Logger
}

func New(svc AuthService, opt Options, log *slog.Logger) *Handler {
	return &Handler{svc: svc, opt: opt, log: log}
}

// Routes returns the HTTP mux shared by all runtimes.
func (h *Handler) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", h.openIDConfiguration)
	mux.HandleFunc("GET /.well-known/jwks.json", h.jwks)
	mux.HandleFunc("GET /oauth/google/login", h.googleLogin)
	mux.HandleFunc("GET /oauth/google/callback", h.googleCallback)
	mux.HandleFunc("POST /oauth/token", h.createAccessToken)
	mux.HandleFunc("POST /oauth/logout", h.logout)
	return h.cors(mux)
}

func (h *Handler) openIDConfiguration(w http.ResponseWriter, r *http.Request) {
	h.writeJSON(w, r, struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}{
		Issuer:  h.opt.OIDCIssuer,
		JWKSURI: h.opt.OIDCIssuer + "/.well-known/jwks.json",
	})
}

func (h *Handler) jwks(w http.ResponseWriter, r *http.Request) {
	h.writeJSON(w, r, h.opt.JWKSet)
}

func (h *Handler) writeJSON(w http.ResponseWriter, r *http.Request, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		h.log.ErrorContext(r.Context(), "write OpenID response", "error", err)
	}
}

func (h *Handler) cors(next http.Handler) http.Handler {
	allowedOrigins := make(map[string]struct{}, len(h.opt.RedirectURIAllowedOrigins))
	for _, origin := range h.opt.RedirectURIAllowedOrigins {
		allowedOrigins[origin] = struct{}{}
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if _, ok := allowedOrigins[origin]; !ok {
			next.ServeHTTP(w, r)
			return
		}

		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.Header().Add("Vary", "Origin")

		if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
			w.Header().Add("Vary", "Access-Control-Request-Method")
			w.Header().Add("Vary", "Access-Control-Request-Headers")
			w.WriteHeader(http.StatusNoContent)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (h *Handler) googleLogin(w http.ResponseWriter, r *http.Request) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	redirectURL := h.opt.FrontendURL
	if values, exists := q["redirect_uri"]; exists {
		if len(values) != 1 {
			http.Error(w, "invalid redirect URI", http.StatusBadRequest)
			return
		}
		redirectURL = values[0]
	}
	redirectURL, err = redirecturi.Validate(redirectURL, h.opt.RedirectURIAllowedOrigins)
	if err != nil {
		http.Error(w, "invalid redirect URI", http.StatusBadRequest)
		return
	}

	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		h.log.ErrorContext(r.Context(), "generate state", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	state := base64.RawURLEncoding.EncodeToString(b[:])
	http.SetCookie(w, h.cookie(stateCookie, state, statePath, 600))
	http.SetCookie(w, h.cookie(redirectCookie, base64.RawURLEncoding.EncodeToString([]byte(redirectURL)), statePath, 600))
	http.Redirect(w, r, h.svc.GoogleLoginURL(state), http.StatusFound)
}

func (h *Handler) googleCallback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()

	// The state cookie is single-use: always clear it.
	http.SetCookie(w, h.cookie(stateCookie, "", statePath, -1))
	http.SetCookie(w, h.cookie(redirectCookie, "", statePath, -1))

	if q.Get("error") != "" {
		http.Error(w, "authorization was denied", http.StatusUnauthorized)
		return
	}
	code, state := q.Get("code"), q.Get("state")
	if code == "" || state == "" || len(code) > maxCodeLen || len(state) > maxStateLen {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	c, err := r.Cookie(stateCookie)
	if err != nil || subtle.ConstantTimeCompare([]byte(c.Value), []byte(state)) != 1 {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}

	redirectURL := h.opt.FrontendURL
	if redirectCookieValue, err := r.Cookie(redirectCookie); err == nil {
		decoded, decodeErr := base64.RawURLEncoding.DecodeString(redirectCookieValue.Value)
		if decodeErr != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		redirectURL, err = redirecturi.Validate(string(decoded), h.opt.RedirectURIAllowedOrigins)
		if err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
	}

	res, err := h.svc.HandleGoogleCallback(ctx, code)
	if err != nil {
		if errors.Is(err, service.ErrUnverifiedIdentity) {
			http.Error(w, "authentication failed", http.StatusUnauthorized)
			return
		}
		if ctx.Err() != nil {
			http.Error(w, "request cancelled", http.StatusServiceUnavailable)
			return
		}
		h.log.ErrorContext(ctx, "google callback failed", "error", err)
		http.Error(w, "authentication failed", http.StatusUnauthorized)
		return
	}

	http.SetCookie(w, h.cookie(refreshCookie, res.RefreshToken, refreshPath, h.opt.RefreshTokenTTL))
	http.Redirect(w, r, redirectURL, http.StatusFound)
}

func (h *Handler) createAccessToken(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(refreshCookie)
	if err != nil || cookie.Value == "" || len(cookie.Value) > maxRefreshTokenLen {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	result, err := h.svc.CreateAccessToken(r.Context(), cookie.Value)
	if err != nil {
		if errors.Is(err, service.ErrInvalidRefreshToken) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Context().Err() != nil {
			http.Error(w, "request cancelled", http.StatusServiceUnavailable)
			return
		}
		h.log.ErrorContext(r.Context(), "access token exchange failed", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	response := struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int    `json:"expires_in"`
	}{
		AccessToken: result.Token,
		TokenType:   "Bearer",
		ExpiresIn:   int(result.ExpiresIn.Seconds()),
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if err := json.NewEncoder(w).Encode(response); err != nil {
		h.log.ErrorContext(r.Context(), "write access token response", "error", err)
	}
}

func (h *Handler) logout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, h.cookie(refreshCookie, "", refreshPath, -1))

	cookie, err := r.Cookie(refreshCookie)
	if err != nil || cookie.Value == "" || len(cookie.Value) > maxRefreshTokenLen {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if err := h.svc.Logout(r.Context(), cookie.Value); err != nil {
		if errors.Is(err, service.ErrInvalidRefreshToken) {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Context().Err() != nil {
			http.Error(w, "request cancelled", http.StatusServiceUnavailable)
			return
		}
		h.log.ErrorContext(r.Context(), "logout failed", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) cookie(name, value, path string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     path,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   h.opt.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	}
}
