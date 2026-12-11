// Package runtime hosts the HTTP handler under local or Lambda execution.
package runtime

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/aws/aws-lambda-go/lambda"
	"github.com/awslabs/aws-lambda-go-api-proxy/httpadapter"

	"furniture-auth-api/internal/config"
)

// Run starts the runtime selected by cfg.Runtime and blocks until it stops.
func Run(ctx context.Context, cfg config.Config, h http.Handler, log *slog.Logger) error {
	switch cfg.Runtime {
	case config.RuntimeLocal:
		return runLocal(ctx, cfg.LocalAddr, h, log)
	case config.RuntimeLambda:
		lambda.Start(httpadapter.NewV2(h).ProxyWithContext)
		return nil
	default:
		return fmt.Errorf("unsupported runtime %q", cfg.Runtime)
	}
}

func runLocal(ctx context.Context, addr string, h http.Handler, log *slog.Logger) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	errc := make(chan error, 1)
	go func() {
		log.Info("listening", "addr", addr)
		errc <- srv.ListenAndServe()
	}()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return err
		}
		if err := <-errc; err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}
