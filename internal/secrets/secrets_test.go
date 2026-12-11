package secrets

import (
	"context"
	"errors"
	"testing"

	"furniture-auth-api/internal/config"

	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
)

type fakeClient struct {
	values map[string]string
	errs   map[string]error
	calls  []string
}

func (f *fakeClient) GetSecretValue(_ context.Context, input *secretsmanager.GetSecretValueInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error) {
	id := *input.SecretId
	f.calls = append(f.calls, id)
	if err := f.errs[id]; err != nil {
		return nil, err
	}
	value, ok := f.values[id]
	if !ok {
		return nil, errors.New("secret not found")
	}
	return &secretsmanager.GetSecretValueOutput{SecretString: &value}, nil
}

func TestResolve(t *testing.T) {
	cfg := config.Config{
		GoogleOAuthSecretsManagerEnabled: true,
		GoogleOAuthSecretID:              "auth/google",
		TokenSecretManagerEnabled:        true,
		TokenSecretSecretID:              "auth/token",
	}
	tokenSecret := "01234567890123456789012345678901"
	client := &fakeClient{values: map[string]string{
		"auth/google": `{"client_id":"google-id","client_secret":"google-secret"}`,
		"auth/token":  tokenSecret,
	}}

	if err := Resolve(context.Background(), &cfg, client); err != nil {
		t.Fatal(err)
	}
	if cfg.GoogleClientID != "google-id" || cfg.GoogleClientSecret != "google-secret" {
		t.Fatalf("unexpected Google credentials: %+v", cfg)
	}
	if string(cfg.TokenSecret) != tokenSecret {
		t.Fatalf("unexpected token secret: %q", cfg.TokenSecret)
	}
	if len(client.calls) != 2 || client.calls[0] != "auth/google" || client.calls[1] != "auth/token" {
		t.Fatalf("unexpected secret requests: %v", client.calls)
	}
}

func TestResolveRejectsInvalidSecretValues(t *testing.T) {
	tests := []struct {
		name   string
		cfg    config.Config
		values map[string]string
	}{
		{
			name: "invalid Google JSON",
			cfg: config.Config{
				GoogleOAuthSecretsManagerEnabled: true,
				GoogleOAuthSecretID:              "auth/google",
			},
			values: map[string]string{"auth/google": "not-json"},
		},
		{
			name: "incomplete Google JSON",
			cfg: config.Config{
				GoogleOAuthSecretsManagerEnabled: true,
				GoogleOAuthSecretID:              "auth/google",
			},
			values: map[string]string{"auth/google": `{"client_id":"id"}`},
		},
		{
			name: "short token secret",
			cfg: config.Config{
				TokenSecretManagerEnabled: true,
				TokenSecretSecretID:       "auth/token",
			},
			values: map[string]string{"auth/token": "too-short"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := Resolve(context.Background(), &test.cfg, &fakeClient{values: test.values}); err == nil {
				t.Fatal("expected secret validation to fail")
			}
		})
	}
}

func TestResolveDoesNotReplaceValuesOnRetrievalFailure(t *testing.T) {
	cfg := config.Config{
		GoogleOAuthSecretsManagerEnabled: true,
		GoogleOAuthSecretID:              "auth/google",
		GoogleClientID:                   "environment-id",
		GoogleClientSecret:               "environment-secret",
	}
	client := &fakeClient{errs: map[string]error{"auth/google": errors.New("request failed")}}
	if err := Resolve(context.Background(), &cfg, client); err == nil {
		t.Fatal("expected retrieval failure")
	}
	if cfg.GoogleClientID != "environment-id" || cfg.GoogleClientSecret != "environment-secret" {
		t.Fatal("environment values should remain unchanged after retrieval failure")
	}
}
