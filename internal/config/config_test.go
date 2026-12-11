package config

import (
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func valid() map[string]string {
	return map[string]string{
		"APP_RUNTIME": "local", "GOOGLE_CLIENT_ID": "id", "GOOGLE_CLIENT_SECRET": "s",
		"GOOGLE_REDIRECT_URL": "http://localhost:8080/oauth/google/callback",
		"FRONTEND_URL":        "http://localhost:3000", "OIDC_ISSUER": "https://api.auth.abc.com",
		"TOKEN_SECRET": strings.Repeat("x", 32),
		"PG_HOST":      "db.example", "PG_PORT": "5432", "PG_DATABASE": "auth",
		"PG_SCHEMA": "auth", "PG_USER": "auth_api", "AWS_REGION": "us-east-1",
	}
}

func TestRuntimeSelection(t *testing.T) {
	for _, rt := range []string{"", "bogus"} {
		m := valid()
		m["APP_RUNTIME"] = rt
		if _, err := Load(env(m)); err == nil {
			t.Fatalf("runtime %q should fail", rt)
		}
	}
	for _, rt := range []string{"local", "lambda"} {
		m := valid()
		m["APP_RUNTIME"] = rt
		if c, err := Load(env(m)); err != nil || c.Runtime != rt || !c.CookieSecure || c.PGPort != 5432 || c.OIDCIssuer != "https://api.auth.abc.com" {
			t.Fatalf("%q: %+v %v", rt, c, err)
		}
	}
}

func TestOIDCIssuerIsRequired(t *testing.T) {
	m := valid()
	delete(m, "OIDC_ISSUER")
	if _, err := Load(env(m)); err == nil || !strings.Contains(err.Error(), "OIDC_ISSUER") {
		t.Fatalf("expected missing OIDC_ISSUER error, got %v", err)
	}
}

func TestOIDCIssuerMustBeAnHTTPOrigin(t *testing.T) {
	for _, value := range []string{
		"ftp://api.auth.abc.com",
		"https://api.auth.abc.com/path",
		"https://api.auth.abc.com?query=1",
		"https://api.auth.abc.com#fragment",
		"https://user@api.auth.abc.com",
	} {
		t.Run(value, func(t *testing.T) {
			m := valid()
			m["OIDC_ISSUER"] = value
			if _, err := Load(env(m)); err == nil || !strings.Contains(err.Error(), "OIDC_ISSUER") {
				t.Fatalf("expected invalid OIDC_ISSUER error, got %v", err)
			}
		})
	}
}

func TestOIDCIssuerTrimsRootSlash(t *testing.T) {
	m := valid()
	m["OIDC_ISSUER"] = "https://api.auth.abc.com/"
	c, err := Load(env(m))
	if err != nil {
		t.Fatal(err)
	}
	if c.OIDCIssuer != "https://api.auth.abc.com" {
		t.Fatalf("OIDC issuer = %q", c.OIDCIssuer)
	}
}

func TestInvalidPGPort(t *testing.T) {
	for _, port := range []string{"0", "65536", "nope"} {
		t.Run(port, func(t *testing.T) {
			m := valid()
			m["PG_PORT"] = port
			if _, err := Load(env(m)); err == nil {
				t.Fatal("expected invalid PG_PORT to fail")
			}
		})
	}
}

func TestMissingSettings(t *testing.T) {
	m := valid()
	delete(m, "GOOGLE_CLIENT_SECRET")
	m["TOKEN_SECRET"] = "short"
	_, err := Load(env(m))
	if err == nil || !strings.Contains(err.Error(), "GOOGLE_CLIENT_SECRET") || !strings.Contains(err.Error(), "TOKEN_SECRET") {
		t.Fatalf("got %v", err)
	}
}

func TestSecretsManagerConfiguration(t *testing.T) {
	m := valid()
	delete(m, "GOOGLE_CLIENT_ID")
	delete(m, "GOOGLE_CLIENT_SECRET")
	delete(m, "TOKEN_SECRET")
	m["GOOGLE_OAUTH_SECRETS_MANAGER_ENABLED"] = "true"
	m["GOOGLE_OAUTH_SECRET_ID"] = "auth/google"
	m["TOKEN_SECRET_SECRETS_MANAGER_ENABLED"] = "true"
	m["TOKEN_SECRET_SECRET_ID"] = "auth/token"

	c, err := Load(env(m))
	if err != nil {
		t.Fatal(err)
	}
	if !c.GoogleOAuthSecretsManagerEnabled || c.GoogleOAuthSecretID != "auth/google" {
		t.Fatalf("unexpected Google Secrets Manager configuration: %+v", c)
	}
	if !c.TokenSecretManagerEnabled || c.TokenSecretSecretID != "auth/token" {
		t.Fatalf("unexpected token Secrets Manager configuration: %+v", c)
	}
}

func TestSecretsManagerRequiresSecretID(t *testing.T) {
	for _, key := range []string{"GOOGLE_OAUTH_SECRET_ID", "TOKEN_SECRET_SECRET_ID"} {
		t.Run(key, func(t *testing.T) {
			m := valid()
			if key == "GOOGLE_OAUTH_SECRET_ID" {
				m["GOOGLE_OAUTH_SECRETS_MANAGER_ENABLED"] = "true"
			} else {
				m["TOKEN_SECRET_SECRETS_MANAGER_ENABLED"] = "true"
			}
			if _, err := Load(env(m)); err == nil || !strings.Contains(err.Error(), key) {
				t.Fatalf("expected missing %s error, got %v", key, err)
			}
		})
	}
}

func TestInvalidSecretsManagerFeatureFlag(t *testing.T) {
	m := valid()
	m["TOKEN_SECRET_SECRETS_MANAGER_ENABLED"] = "sometimes"
	if _, err := Load(env(m)); err == nil || !strings.Contains(err.Error(), "TOKEN_SECRET_SECRETS_MANAGER_ENABLED") {
		t.Fatalf("expected invalid feature flag error, got %v", err)
	}
}

func TestRedirectURIAllowedOrigins(t *testing.T) {
	m := valid()
	m["OAUTH_REDIRECT_URI_ALLOWED_ORIGINS"] = "https://shop.example, http://localhost:3000/"
	c, err := Load(env(m))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"http://localhost:3000", "https://shop.example"}
	if len(c.RedirectURIAllowedOrigins) != len(want) {
		t.Fatalf("got origins %v", c.RedirectURIAllowedOrigins)
	}
	for i := range want {
		if c.RedirectURIAllowedOrigins[i] != want[i] {
			t.Fatalf("got origins %v, want %v", c.RedirectURIAllowedOrigins, want)
		}
	}
}

func TestInvalidRedirectURIAllowedOrigins(t *testing.T) {
	for _, value := range []string{"https://shop.example/path", "https://shop.example, ,https://other.example", "ftp://shop.example"} {
		t.Run(value, func(t *testing.T) {
			m := valid()
			m["OAUTH_REDIRECT_URI_ALLOWED_ORIGINS"] = value
			if _, err := Load(env(m)); err == nil {
				t.Fatal("expected invalid allowed origins to fail")
			}
		})
	}
}
