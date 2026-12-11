// Package config loads application configuration from the environment.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"furniture-auth-api/internal/redirecturi"
)

const (
	RuntimeLocal  = "local"
	RuntimeLambda = "lambda"
)

// Config holds all environment-specific settings.
type Config struct {
	Runtime                          string
	LocalAddr                        string
	PGHost                           string
	PGPort                           uint16
	PGDatabase                       string
	PGSchema                         string
	PGUser                           string
	AWSRegion                        string
	GoogleOAuthSecretsManagerEnabled bool
	GoogleOAuthSecretID              string
	GoogleClientID                   string
	GoogleClientSecret               string
	GoogleRedirectURL                string
	FrontendURL                      string
	OIDCIssuer                       string
	RedirectURIAllowedOrigins        []string
	TokenSecretManagerEnabled        bool
	TokenSecretSecretID              string
	TokenSecret                      []byte
	CookieSecure                     bool
	RefreshTokenTTL                  time.Duration
}

// Load reads configuration using getenv (e.g. os.Getenv) and validates it.
func Load(getenv func(string) string) (Config, error) {
	c := Config{
		Runtime:             getenv("APP_RUNTIME"),
		LocalAddr:           getenv("LOCAL_ADDR"),
		PGHost:              getenv("PG_HOST"),
		PGDatabase:          getenv("PG_DATABASE"),
		PGSchema:            getenv("PG_SCHEMA"),
		PGUser:              getenv("PG_USER"),
		AWSRegion:           getenv("AWS_REGION"),
		GoogleOAuthSecretID: getenv("GOOGLE_OAUTH_SECRET_ID"),
		GoogleClientID:      getenv("GOOGLE_CLIENT_ID"),
		GoogleClientSecret:  getenv("GOOGLE_CLIENT_SECRET"),
		GoogleRedirectURL:   getenv("GOOGLE_REDIRECT_URL"),
		FrontendURL:         getenv("FRONTEND_URL"),
		OIDCIssuer:          getenv("OIDC_ISSUER"),
		TokenSecretSecretID: getenv("TOKEN_SECRET_SECRET_ID"),
		TokenSecret:         []byte(getenv("TOKEN_SECRET")),
		CookieSecure:        true,
		RefreshTokenTTL:     30 * 24 * time.Hour,
	}

	var err error
	c.GoogleOAuthSecretsManagerEnabled, err = parseBool(getenv, "GOOGLE_OAUTH_SECRETS_MANAGER_ENABLED")
	if err != nil {
		return Config{}, err
	}
	c.TokenSecretManagerEnabled, err = parseBool(getenv, "TOKEN_SECRET_SECRETS_MANAGER_ENABLED")
	if err != nil {
		return Config{}, err
	}

	switch c.Runtime {
	case RuntimeLocal, RuntimeLambda:
	case "":
		return Config{}, errors.New("APP_RUNTIME is required (local or lambda)")
	default:
		return Config{}, fmt.Errorf("invalid APP_RUNTIME %q (want local or lambda)", c.Runtime)
	}

	if c.LocalAddr == "" {
		c.LocalAddr = ":8080"
	}

	portText := getenv("PG_PORT")
	if portText != "" {
		port, err := strconv.Atoi(portText)
		if err != nil || port < 1 || port > 65535 {
			return Config{}, fmt.Errorf("invalid PG_PORT %q (want 1-65535)", portText)
		}
		c.PGPort = uint16(port)
	}

	if v := getenv("COOKIE_SECURE"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return Config{}, fmt.Errorf("invalid COOKIE_SECURE: %w", err)
		}
		c.CookieSecure = b
	}

	if v := getenv("REFRESH_TOKEN_TTL"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return Config{}, fmt.Errorf("invalid REFRESH_TOKEN_TTL %q", v)
		}
		c.RefreshTokenTTL = d
	}

	var missing []string
	for name, v := range map[string]string{
		"GOOGLE_REDIRECT_URL": c.GoogleRedirectURL,
		"FRONTEND_URL":        c.FrontendURL,
		"OIDC_ISSUER":         c.OIDCIssuer,
		"PG_HOST":             c.PGHost,
		"PG_PORT":             portText,
		"PG_DATABASE":         c.PGDatabase,
		"PG_SCHEMA":           c.PGSchema,
		"PG_USER":             c.PGUser,
		"AWS_REGION":          c.AWSRegion,
	} {
		if v == "" {
			missing = append(missing, name)
		}
	}

	if c.GoogleOAuthSecretsManagerEnabled {
		if c.GoogleOAuthSecretID == "" {
			missing = append(missing, "GOOGLE_OAUTH_SECRET_ID")
		}
	} else {
		if c.GoogleClientID == "" {
			missing = append(missing, "GOOGLE_CLIENT_ID")
		}
		if c.GoogleClientSecret == "" {
			missing = append(missing, "GOOGLE_CLIENT_SECRET")
		}
	}
	if c.TokenSecretManagerEnabled {
		if c.TokenSecretSecretID == "" {
			missing = append(missing, "TOKEN_SECRET_SECRET_ID")
		}
	} else if len(c.TokenSecret) < 32 {
		missing = append(missing, "TOKEN_SECRET (min 32 bytes)")
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return Config{}, fmt.Errorf("missing or invalid configuration: %s", strings.Join(missing, ", "))
	}

	c.OIDCIssuer, err = validateIssuer(c.OIDCIssuer)
	if err != nil {
		return Config{}, fmt.Errorf("invalid OIDC_ISSUER: %w", err)
	}

	frontendOrigin, err := redirecturi.Origin(c.FrontendURL)
	if err != nil {
		return Config{}, fmt.Errorf("invalid FRONTEND_URL: %w", err)
	}
	if _, err := redirecturi.Validate(c.FrontendURL, []string{frontendOrigin}); err != nil {
		return Config{}, fmt.Errorf("invalid FRONTEND_URL: %w", err)
	}
	origins := []string{frontendOrigin}
	seenOrigins := map[string]bool{frontendOrigin: true}
	configuredOrigins := strings.TrimSpace(getenv("OAUTH_REDIRECT_URI_ALLOWED_ORIGINS"))
	if configuredOrigins != "" {
		for _, rawOrigin := range strings.Split(configuredOrigins, ",") {
			rawOrigin = strings.TrimSpace(rawOrigin)
			if rawOrigin == "" {
				return Config{}, errors.New("invalid OAUTH_REDIRECT_URI_ALLOWED_ORIGINS: empty origin")
			}
			origin, err := redirecturi.ParseAllowedOrigin(rawOrigin)
			if err != nil {
				return Config{}, fmt.Errorf("invalid OAUTH_REDIRECT_URI_ALLOWED_ORIGINS: %w", err)
			}
			if !seenOrigins[origin] {
				origins = append(origins, origin)
				seenOrigins[origin] = true
			}
		}
	}
	c.RedirectURIAllowedOrigins = origins

	return c, nil
}

func validateIssuer(value string) (string, error) {
	parsed, err := url.Parse(value)
	if err != nil {
		return "", err
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") ||
		parsed.Host == "" ||
		parsed.User != nil ||
		(parsed.Path != "" && parsed.Path != "/") ||
		parsed.RawQuery != "" ||
		parsed.ForceQuery ||
		strings.Contains(value, "#") {
		return "", errors.New("want an HTTP(S) origin without credentials, path, query, or fragment")
	}
	return strings.TrimSuffix(value, "/"), nil
}

func parseBool(getenv func(string) string, name string) (bool, error) {
	value := getenv(name)
	if value == "" {
		return false, nil
	}
	enabled, err := strconv.ParseBool(value)
	if err != nil {
		return false, fmt.Errorf("invalid %s: %w", name, err)
	}
	return enabled, nil
}
