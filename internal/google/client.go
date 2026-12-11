// Package google implements the Google OAuth 2.0 client.
package google

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"golang.org/x/oauth2"
	googleoauth "golang.org/x/oauth2/google"

	"furniture-auth-api/internal/service"
)

const userInfoURL = "https://openidconnect.googleapis.com/v1/userinfo"

// Client exchanges authorization codes and fetches profiles.
type Client struct {
	cfg  *oauth2.Config
	http *http.Client
}

func NewClient(clientID, clientSecret, redirectURL string) *Client {
	return &Client{
		cfg: &oauth2.Config{
			ClientID:     clientID,
			ClientSecret: clientSecret,
			RedirectURL:  redirectURL,
			Scopes:       []string{"openid", "email", "profile"},
			Endpoint:     googleoauth.Endpoint,
		},
		http: &http.Client{Timeout: 10 * time.Second},
	}
}

// AuthCodeURL returns the Google consent URL for the given state.
func (c *Client) AuthCodeURL(state string) string { return c.cfg.AuthCodeURL(state) }

// Exchange trades the code for a token and loads the user's profile.
func (c *Client) Exchange(ctx context.Context, code string) (service.GoogleProfile, error) {
	ctx = context.WithValue(ctx, oauth2.HTTPClient, c.http)
	tok, err := c.cfg.Exchange(ctx, code)
	if err != nil {
		return service.GoogleProfile{}, fmt.Errorf("exchange code: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, userInfoURL, nil)
	if err != nil {
		return service.GoogleProfile{}, err
	}

	resp, err := c.cfg.Client(ctx, tok).Do(req)
	if err != nil {
		return service.GoogleProfile{}, fmt.Errorf("fetch userinfo: %w", err)
	}

	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return service.GoogleProfile{}, fmt.Errorf("fetch userinfo: status %d", resp.StatusCode)
	}

	var p struct {
		Sub           string `json:"sub"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		Name          string `json:"name"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&p); err != nil {
		return service.GoogleProfile{}, fmt.Errorf("decode userinfo: %w", err)
	}

	return service.GoogleProfile{Subject: p.Sub, Email: p.Email, EmailVerified: p.EmailVerified, Name: p.Name}, nil
}
