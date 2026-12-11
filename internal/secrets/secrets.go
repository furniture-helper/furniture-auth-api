// Package secrets resolves configured application secrets from AWS Secrets Manager.
package secrets

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"furniture-auth-api/internal/config"

	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
)

type Client interface {
	GetSecretValue(ctx context.Context, input *secretsmanager.GetSecretValueInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error)
}

// Resolve fetches opted-in secrets and stores their values in cfg.
func Resolve(ctx context.Context, cfg *config.Config, client Client) error {
	if cfg == nil {
		return errors.New("configuration is required")
	}
	if client == nil && (cfg.GoogleOAuthSecretsManagerEnabled || cfg.TokenSecretManagerEnabled) {
		return errors.New("Secrets Manager client is required")
	}

	if cfg.GoogleOAuthSecretsManagerEnabled {
		output, err := client.GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{
			SecretId: &cfg.GoogleOAuthSecretID,
		})
		if err != nil {
			return fmt.Errorf("retrieve Google OAuth credentials from Secrets Manager: %w", err)
		}
		if output == nil || output.SecretString == nil {
			return errors.New("Google OAuth credentials secret must contain a JSON string")
		}
		var credentials struct {
			ClientID     string `json:"client_id"`
			ClientSecret string `json:"client_secret"`
		}
		if err := json.Unmarshal([]byte(*output.SecretString), &credentials); err != nil {
			return fmt.Errorf("decode Google OAuth credentials secret: %w", err)
		}
		if strings.TrimSpace(credentials.ClientID) == "" || strings.TrimSpace(credentials.ClientSecret) == "" {
			return errors.New("Google OAuth credentials secret must include client_id and client_secret")
		}
		cfg.GoogleClientID = strings.TrimSpace(credentials.ClientID)
		cfg.GoogleClientSecret = strings.TrimSpace(credentials.ClientSecret)
	}

	if cfg.TokenSecretManagerEnabled {
		output, err := client.GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{
			SecretId: &cfg.TokenSecretSecretID,
		})
		if err != nil {
			return fmt.Errorf("retrieve TOKEN_SECRET from Secrets Manager: %w", err)
		}
		if output == nil || output.SecretString == nil {
			return errors.New("TOKEN_SECRET secret must contain PEM-encoded private key text")
		}
		if len(*output.SecretString) < 32 {
			return errors.New("TOKEN_SECRET secret must be at least 32 bytes")
		}
		cfg.TokenSecret = []byte(*output.SecretString)
	}

	return nil
}
