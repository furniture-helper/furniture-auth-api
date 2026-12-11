// Package postgres provides PostgreSQL repositories for authentication data.
package postgres

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/feature/rds/auth"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"furniture-auth-api/internal/domain"
)

// PoolOptions contains the RDS connection settings used to create the pool.
type PoolOptions struct {
	Host     string
	Port     uint16
	Database string
	User     string
	Region   string
}

// OpenPool creates and validates a PostgreSQL connection pool authenticated
// with RDS IAM. A fresh IAM token is generated for each new connection.
func OpenPool(ctx context.Context, options PoolOptions) (*pgxpool.Pool, error) {
	if options.Host == "" || options.Port == 0 || options.Database == "" ||
		options.User == "" || options.Region == "" {
		return nil, errors.New("incomplete RDS PostgreSQL connection options")
	}

	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(options.Region))
	if err != nil {
		return nil, fmt.Errorf("load AWS configuration: %w", err)
	}
	credentials := aws.NewCredentialsCache(awsCfg.Credentials)

	endpoint := net.JoinHostPort(options.Host, strconv.Itoa(int(options.Port)))
	connectionURL := url.URL{
		Scheme: "postgres",
		Host:   endpoint,
		Path:   "/" + options.Database,
		User:   url.User(options.User),
	}
	query := url.Values{}
	query.Set("sslmode", "require")
	connectionURL.RawQuery = query.Encode()

	poolConfig, err := pgxpool.ParseConfig(connectionURL.String())
	if err != nil {
		return nil, fmt.Errorf("parse PostgreSQL connection configuration: %w", err)
	}
	poolConfig.MaxConns = 4
	poolConfig.BeforeConnect = func(ctx context.Context, connConfig *pgx.ConnConfig) error {
		token, err := auth.BuildAuthToken(ctx, endpoint, options.Region, options.User, credentials)
		if err != nil {
			return fmt.Errorf("generate RDS IAM auth token: %w", err)
		}
		connConfig.Password = token
		return nil
	}

	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		return nil, fmt.Errorf("create PostgreSQL connection pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("validate PostgreSQL connection: %w", err)
	}
	return pool, nil
}

// Repository implements user and refresh-token persistence using the schema
// supplied at construction.
type Repository struct {
	pool   *pgxpool.Pool
	schema string
}

func New(pool *pgxpool.Pool, schema string) *Repository {
	return &Repository{pool: pool, schema: pgx.Identifier{schema}.Sanitize()}
}

// FindByEmail returns the user and whether a matching email exists.
func (r *Repository) FindByEmail(ctx context.Context, email string) (domain.User, bool, error) {
	query := fmt.Sprintf(`
		SELECT u.user_id::text, u.email, roles.role_name
		FROM %s.users AS u
		JOIN %s.roles AS roles ON roles.role_id = u.role
		WHERE u.email = $1`, r.schema, r.schema)

	var user domain.User
	err := r.pool.QueryRow(ctx, query, email).Scan(&user.ID, &user.Email, &user.Role)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.User{}, false, nil
	}
	if err != nil {
		return domain.User{}, false, fmt.Errorf("find user by email: %w", err)
	}
	return user, true, nil
}

// Create inserts a user or returns the account already stored for the email.
func (r *Repository) Create(ctx context.Context, user domain.User) (domain.User, error) {
	id, err := newUUID()
	if err != nil {
		return domain.User{}, fmt.Errorf("generate user ID: %w", err)
	}
	role := user.Role
	if role == "" {
		role = domain.RoleUser
	}

	query := fmt.Sprintf(`
		WITH role_row AS (
			SELECT role_id FROM %s.roles WHERE role_name = $1
		)
		INSERT INTO %s.users AS u (user_id, email, role)
		SELECT $2::uuid, $3, role_row.role_id FROM role_row
		ON CONFLICT (email) DO UPDATE SET email = EXCLUDED.email
		RETURNING u.user_id::text, u.email,
			(SELECT role_name FROM %s.roles AS role_row WHERE role_row.role_id = u.role)`,
		r.schema, r.schema, r.schema)

	var stored domain.User
	err = r.pool.QueryRow(ctx, query, role, id, user.Email).Scan(
		&stored.ID, &stored.Email, &stored.Role,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.User{}, fmt.Errorf("create user: role %q does not exist", role)
	}
	if err != nil {
		return domain.User{}, fmt.Errorf("create user: %w", err)
	}
	return stored, nil
}

// Register stores the fingerprint and lifetime of an issued refresh token.
func (r *Repository) Register(ctx context.Context, fingerprint [sha256.Size]byte, userID string, expiresAt time.Time) error {
	query := fmt.Sprintf(`
		INSERT INTO %s.refresh_tokens (token, user_id, expires_at)
		VALUES ($1, $2::uuid, $3)`, r.schema)
	if _, err := r.pool.Exec(ctx, query, hex.EncodeToString(fingerprint[:]), userID, expiresAt); err != nil {
		return fmt.Errorf("register refresh token: %w", err)
	}
	return nil
}

// Revoke marks a stored refresh token as revoked. Missing tokens are a no-op.
func (r *Repository) Revoke(ctx context.Context, fingerprint [sha256.Size]byte) error {
	query := fmt.Sprintf(`
		UPDATE %s.refresh_tokens
		SET revoked_at = COALESCE(revoked_at, CURRENT_TIMESTAMP)
		WHERE token = $1`, r.schema)
	if _, err := r.pool.Exec(ctx, query, hex.EncodeToString(fingerprint[:])); err != nil {
		return fmt.Errorf("revoke refresh token: %w", err)
	}
	return nil
}

// IsActive reports whether a registered refresh token is unrevoked and unexpired.
func (r *Repository) IsActive(ctx context.Context, fingerprint [sha256.Size]byte) (bool, error) {
	query := fmt.Sprintf(`
		SELECT EXISTS (
			SELECT 1
			FROM %s.refresh_tokens
			WHERE token = $1
				AND revoked_at IS NULL
				AND expires_at > CURRENT_TIMESTAMP
		)`, r.schema)
	var active bool
	if err := r.pool.QueryRow(ctx, query, hex.EncodeToString(fingerprint[:])).Scan(&active); err != nil {
		return false, fmt.Errorf("check refresh token: %w", err)
	}
	return active, nil
}

func newUUID() (string, error) {
	var bytes [16]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		return "", err
	}
	bytes[6] = (bytes[6] & 0x0f) | 0x40
	bytes[8] = (bytes[8] & 0x3f) | 0x80
	encoded := hex.EncodeToString(bytes[:])
	return encoded[:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:], nil
}
