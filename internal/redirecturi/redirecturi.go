package redirecturi

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

const MaxLength = 2048

// Origin returns the canonical HTTP(S) origin for an absolute URL.
func Origin(raw string) (string, error) {
	if strings.ContainsAny(raw, "\\\r\n") {
		return "", fmt.Errorf("invalid URL")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if !u.IsAbs() || (scheme != "http" && scheme != "https") || u.Opaque != "" || u.User != nil {
		return "", fmt.Errorf("URL must be absolute HTTP(S)")
	}

	hostname := strings.ToLower(u.Hostname())
	if hostname == "" || strings.HasSuffix(u.Host, ":") {
		return "", fmt.Errorf("URL must have a valid host")
	}
	port := u.Port()
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", fmt.Errorf("URL must have a valid port")
		}
		if (scheme == "http" && n == 80) || (scheme == "https" && n == 443) {
			port = ""
		}
	}

	host := hostname
	if strings.Contains(hostname, ":") {
		host = "[" + hostname + "]"
	}
	if port != "" {
		host += ":" + port
	}
	return scheme + "://" + host, nil
}

// ParseAllowedOrigin validates a configured origin, which may have one trailing slash.
func ParseAllowedOrigin(raw string) (string, error) {
	if strings.TrimSpace(raw) != raw {
		return "", fmt.Errorf("origin must not contain surrounding whitespace")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid origin: %w", err)
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(raw, "#") {
		return "", fmt.Errorf("value must be an origin")
	}
	return Origin(raw)
}

// Validate checks that a redirect URI is an absolute HTTP(S) URL on an allowed origin.
func Validate(raw string, allowedOrigins []string) (string, error) {
	if raw == "" || len(raw) > MaxLength || strings.Contains(raw, "#") {
		return "", fmt.Errorf("invalid redirect URI")
	}
	origin, err := Origin(raw)
	if err != nil {
		return "", fmt.Errorf("invalid redirect URI: %w", err)
	}
	for _, allowed := range allowedOrigins {
		allowedOrigin, err := Origin(allowed)
		if err != nil {
			return "", fmt.Errorf("invalid configured redirect origin: %w", err)
		}
		if origin == allowedOrigin {
			return raw, nil
		}
	}
	return "", fmt.Errorf("redirect URI origin is not allowed")
}
