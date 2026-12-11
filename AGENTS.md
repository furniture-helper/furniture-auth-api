# Repository guidance

This repository is a Go authentication API designed for AWS Lambda. Keep guidance and implementation aligned as the project grows.

## Current state

- Layout: `main.go` (composition), `internal/{config,domain,service,handler,google,token,runtime,repository/{memory,postgres}}`. The application uses PostgreSQL-backed user and refresh-token repositories; memory repositories remain available for deterministic tests.
- Routes (`net/http` mux, shared by both runtimes; Lambda uses API Gateway REST API payload format 1.0 via `aws-lambda-go-api-proxy`): `GET /.well-known/openid-configuration` and `GET /.well-known/jwks.json` publish the configured issuer and ES256 public key; `GET /oauth/google/login` (accepts an optional trusted-origin `redirect_uri`, sets HttpOnly state/redirect cookies, redirects to Google), `GET /oauth/google/callback` (verifies state, exchanges code, upserts user, sets HttpOnly `refresh_token` cookie, redirects to the requested URI or `FRONTEND_URL`), `POST /oauth/token` (validates the HttpOnly `refresh_token` cookie and returns a 15-minute access token as JSON), and `POST /oauth/logout` (revokes the valid refresh token and clears its cookie; missing or invalid cookies receive an idempotent `204 No Content`). CORS allows credentialed requests only from trusted origins.
- Refresh-token fingerprints, expiry, and revocation are stored durably in PostgreSQL, shared across Lambda execution environments.
- Required env vars: `APP_RUNTIME`, `PG_HOST`, `PG_PORT`, `PG_DATABASE`, `PG_SCHEMA`, `PG_USER`, `AWS_REGION`, `GOOGLE_REDIRECT_URL`, `FRONTEND_URL`, and `OIDC_ISSUER`. `OIDC_ISSUER` is the canonical public HTTP(S) origin (no path, query, or fragment) advertised by discovery and included as the JWT `iss` claim; deploy with the externally reachable HTTPS origin. The JWKS URI is derived as `<OIDC_ISSUER>/.well-known/jwks.json`. `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` are required unless `GOOGLE_OAUTH_SECRETS_MANAGER_ENABLED=true`, in which case `GOOGLE_OAUTH_SECRET_ID` is required and identifies a JSON secret with `client_id` and `client_secret`. `TOKEN_SECRET` must be a PEM-encoded ECDSA P-256 private key in PKCS#8 (`PRIVATE KEY`) or SEC1 (`EC PRIVATE KEY`) format; it is required unless `TOKEN_SECRET_SECRETS_MANAGER_ENABLED=true`, in which case `TOKEN_SECRET_SECRET_ID` identifies a secret containing that PEM text. Both Secrets Manager feature flags default to `false`; an enabled secret is retrieved at startup and retrieval or validation failure stops startup without falling back to environment values. JWTs use ES256 and the stable key ID `key-2026-01`; this API derives the verification public key from the configured private key. Optional: `LOCAL_ADDR` (default `:8080`), `COOKIE_SECURE` (default `true`; set `false` for plain-HTTP local), `REFRESH_TOKEN_TTL` (default `720h`), `OAUTH_REDIRECT_URI_ALLOWED_ORIGINS` (comma-separated trusted HTTP(S) origins used for OAuth redirects and CORS; the `FRONTEND_URL` origin is always trusted).
- PostgreSQL connections use RDS IAM authentication with the AWS SDK default credential chain. A new IAM auth token is generated before each new pooled connection; established connections do not need token refresh. Configure AWS credentials locally (for example, an AWS profile) and grant the Lambda execution role permission to connect as the configured RDS database user. If either Secrets Manager feature flag is enabled, also grant `secretsmanager:GetSecretValue` for the configured secret ARNs to the local AWS identity and Lambda execution role.
- Local run with Air: install Air with `go install github.com/air-verse/air@latest`, copy `.env.example` to `.env`, fill in Google OAuth credentials and a PEM-encoded ECDSA P-256 private key in `TOKEN_SECRET` or enable the corresponding Secrets Manager flags and configure secret IDs, set RDS connection settings, and configure local AWS credentials with RDS IAM connect permission plus `secretsmanager:GetSecretValue` when secrets are enabled; then run `air`. `.air.toml` loads `.env`, watches Go files and `.env`, and rebuilds/restarts the API. `.env` and Air's `tmp/` output are git-ignored.
- Direct run: export the required environment variables and run `go run .` (use `go run -buildvcs=false .` outside a git repository). Direct `go run` does not load `.env`; use Air for the `.env`-based local workflow. For plain HTTP local development set `COOKIE_SECURE=false`. Tests: `go test ./...`, `go vet ./...`.
- Not yet implemented: rate limiting.

## Architecture

Use a one-way handler → service → repository flow:

- **Handlers (transport adapters):** Translate incoming HTTP, API Gateway, or Lambda event data into application inputs; validate transport-level shape; call services; and map results and errors to transport responses. Keep business rules out of handlers.
- **Services (application layer):** Own authentication and other business rules, coordinate work, enforce authorization, and depend on small interfaces rather than concrete infrastructure. Keep AWS event types and HTTP framework types out of this layer.
- **Repositories (persistence layer):** Implement service-facing interfaces for data access. PostgreSQL uses the schema configured by `PG_SCHEMA`; user lookup is by verified email, and the database must enforce uniqueness for `users.email`. Roles must be provisioned in the database ahead of time (at minimum, `user`); the application must not create roles. Refresh JWTs are stored only as SHA-256 fingerprints. Keep database queries and persistence-specific details here; do not put business decisions in repositories.

Construct dependencies explicitly and inject them at startup. Handlers should depend on services, and services should depend on repository interfaces; do not let handlers bypass services to call repositories directly. Keep interfaces small and define them near the code that consumes them. Return errors with useful context, handle them at the transport boundary, and never turn failures into success-shaped responses.

The local HTTP and Lambda entrypoints must call the same service layer so local testing exercises the application behavior used in deployment. Keep their transport-specific request/response conversion in separate adapters.

## Runtime modes and local testing

Use the `APP_RUNTIME` environment variable to select exactly one runtime mode:

- `local` starts the local HTTP server.
- `lambda` starts the AWS Lambda adapter.

Require an explicit supported value and fail startup with a clear error for a missing or invalid value; do not silently fall back to a different runtime. Keep runtime selection in the composition/startup code rather than branching on this flag inside services or repositories. Configure local listeners and other environment-specific values separately from the runtime selector.

Run the local workflow with `APP_RUNTIME=local`, then exercise the same routes and service logic used by Lambda. For example, with Air and a local `.env` file:

```powershell
Copy-Item .env.example .env
# Fill in Google OAuth credentials and a PEM-encoded ECDSA P-256 TOKEN_SECRET, or enable their Secrets Manager flags and set their secret IDs.
# Configure RDS connection settings in .env and AWS credentials for IAM database authentication.
go install github.com/air-verse/air@latest
air
```

Air loads `.env` using `.air.toml`. To run without Air, export the environment variables before starting the process. In Bash, the equivalent setup is:

```sh
cp .env.example .env
# Fill in Google OAuth credentials and a PEM-encoded ECDSA P-256 TOKEN_SECRET, or enable their Secrets Manager flags and set their secret IDs.
go install github.com/air-verse/air@latest
air
```

Use `go test ./...` for the Go test suite and `go vet ./...` for static checks. Format changed Go files with `gofmt`. Add tests as behavior is introduced; do not describe these checks as already present if the repository has not added them.

## Go implementation practices

- Follow standard Go formatting and naming. Keep packages focused and avoid unnecessary abstractions or dependency frameworks.
- Pass `context.Context` through request-scoped work, especially I/O, and honor cancellation and deadlines.
- Prefer explicit dependency construction and typed inputs/outputs. Avoid mutable package-level state and hidden initialization.
- Wrap errors with `%w` when callers need to inspect causes; do not discard errors. Avoid `panic` for expected application or infrastructure failures.
- Validate untrusted input at the boundary, enforce size and format limits, and keep validation separate from authorization decisions.
- Keep public APIs and configuration documented. Update tests when behavior changes.

## AWS Lambda operations

- Keep the Lambda adapter thin and translate Lambda/API Gateway events at the edge. The Lambda runtime uses API Gateway REST API payload format 1.0 through `aws-lambda-go-api-proxy`; do not couple application services to a particular Lambda event type.
- Build reusable, concurrency-safe clients during startup where appropriate, but never store request-specific identity or mutable request data in globals. Assume an execution environment can serve multiple invocations.
- Propagate invocation context and deadlines to downstream calls. Set sensible timeouts and bound retries so work respects the invocation deadline.
- Read configuration from the environment or an approved configuration source. Never commit credentials or secrets; grant the function only the IAM permissions it needs.
- Use structured logs with request/correlation identifiers. Log unexpected internal errors at request or startup boundaries, but do not log expected client rejections or cancellations. Never log passwords, access tokens, secret values, or sensitive authentication payloads. Return sanitized client errors and keep internal details in appropriately protected logs.
- Make startup/configuration failures visible. Do not silently substitute unsafe defaults for missing secrets or required settings.

## Authentication and security

- Treat credentials, tokens, and identity claims as untrusted input. Authenticate first and authorize every protected operation against the requested resource and action.
- Use established cryptographic libraries and vetted password-hashing algorithms; never store plaintext passwords or invent cryptography. Protect tokens and secrets in transit and at rest, and define expiration, rotation, and revocation behavior when the auth design is chosen. Access and refresh tokens are ES256-signed JWTs with the configured issuer, key ID `key-2026-01`, and `access` and `refresh` audiences respectively; access tokens have a fixed 15-minute lifetime and the token endpoint does not rotate the refresh token.
- Both signed access and refresh JWTs carry the authenticated user's `email` and `role` claims; the current role for all users is `user`.
- Use constant-time comparison where secret comparison requires it, and avoid exposing whether a username or credential specifically was incorrect.
- Apply request-size and input limits, rate limiting or abuse controls appropriate to the endpoint, and restrictive CORS settings if browser clients are supported.
- Keep authentication failures and other client errors free of secrets and implementation details. Do not log credentials or bearer tokens, even at debug level.
- Add security-focused tests for invalid credentials, authorization boundaries, malformed input, and error responses as relevant behavior is implemented.

## Tests and changes

Test business rules in services, transport mapping in handlers/adapters, and persistence behavior with repository-focused tests. Prefer deterministic tests; use fakes for service dependencies where useful, and reserve mocks for boundaries where interaction itself matters. Include local HTTP integration coverage for routes and runtime startup once those entrypoints exist.

Keep changes scoped, preserve existing behavior unless a change is intentional, and update this file when the architecture, runtime selection, or verified development commands change.
