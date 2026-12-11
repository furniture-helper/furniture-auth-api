package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"

	"furniture-auth-api/internal/config"
	"furniture-auth-api/internal/google"
	"furniture-auth-api/internal/handler"
	"furniture-auth-api/internal/repository/postgres"
	"furniture-auth-api/internal/runtime"
	"furniture-auth-api/internal/secrets"
	"furniture-auth-api/internal/service"
	"furniture-auth-api/internal/token"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("application failed", "error", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	if cfg.GoogleOAuthSecretsManagerEnabled || cfg.TokenSecretManagerEnabled {
		awsCfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(cfg.AWSRegion))
		if err != nil {
			return fmt.Errorf("load AWS configuration for Secrets Manager: %w", err)
		}
		client := secretsmanager.NewFromConfig(awsCfg)
		if err := secrets.Resolve(ctx, &cfg, client); err != nil {
			return err
		}
	}

	tokenPrivateKey, err := token.ParsePrivateKey(cfg.TokenSecret)
	if err != nil {
		return fmt.Errorf("parse TOKEN_SECRET ECDSA private key: %w", err)
	}

	pool, err := postgres.OpenPool(ctx, postgres.PoolOptions{
		Host:     cfg.PGHost,
		Port:     cfg.PGPort,
		Database: cfg.PGDatabase,
		User:     cfg.PGUser,
		Region:   cfg.AWSRegion,
	})
	if err != nil {
		return err
	}
	defer pool.Close()

	repository := postgres.New(pool, cfg.PGSchema)
	tokens := token.NewIssuer(tokenPrivateKey, cfg.RefreshTokenTTL, cfg.OIDCIssuer)
	svc := service.NewAuthService(
		google.NewClient(cfg.GoogleClientID, cfg.GoogleClientSecret, cfg.GoogleRedirectURL),
		repository,
		tokens,
		repository,
	)
	h := handler.New(svc, handler.Options{
		FrontendURL:               cfg.FrontendURL,
		RedirectURIAllowedOrigins: cfg.RedirectURIAllowedOrigins,
		OIDCIssuer:                cfg.OIDCIssuer,
		JWKSet:                    tokens.PublicJWKS(),
		CookieSecure:              cfg.CookieSecure,
		RefreshTokenTTL:           int(cfg.RefreshTokenTTL.Seconds()),
	}, log)

	return runtime.Run(ctx, cfg, h.Routes(), log)
}
