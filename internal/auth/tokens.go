package auth

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"strings"
	"time"
)

// TokenPrefix starts every API token, so a leaked one is easy to spot in a scan.
const TokenPrefix = "ncc_"

// MaxTokenLifetime is the longest an API token may live.
const MaxTokenLifetime = 365 * 24 * time.Hour

// Errors returned by the token calls.
var (
	ErrBadToken    = errors.New("invalid, expired or revoked API token")
	ErrNoToken     = errors.New("no such token")
	ErrTokenName   = errors.New("give the token a name of 1 to 64 characters")
	ErrTokenTaken  = errors.New("a token with that name already exists")
	ErrTokenExpiry = errors.New("a token must expire within 365 days")
)

// APIToken describes a token. The secret itself is only shown once, when it is created.
type APIToken struct {
	ID        int64      `json:"id"`
	Name      string     `json:"name"`
	Role      string     `json:"role"`
	CreatedBy string     `json:"created_by"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt time.Time  `json:"expires_at"`
	LastUsed  *time.Time `json:"last_used,omitempty"`
}

// CreateToken makes a token with the given role that expires after ttl and returns the secret.
func (s *Service) CreateToken(ctx context.Context, name, role, createdBy string, ttl time.Duration) (*APIToken, string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 64 {
		return nil, "", ErrTokenName
	}
	if !ValidRole(role) {
		return nil, "", errors.New("role must be viewer, operator or admin")
	}
	if ttl <= 0 || ttl > MaxTokenLifetime {
		return nil, "", ErrTokenExpiry
	}
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	secret := TokenPrefix + base64.RawURLEncoding.EncodeToString(b)
	now := time.Now().UTC()
	t := &APIToken{Name: name, Role: role, CreatedBy: createdBy, CreatedAt: now, ExpiresAt: now.Add(ttl)}
	res, err := s.db.ExecContext(ctx, `INSERT INTO api_tokens (name, token_hash, role, created_by, created_at, expires_at) VALUES (?,?,?,?,?,?)`,
		name, tokenHash(secret), role, createdBy, now, t.ExpiresAt)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, "", ErrTokenTaken
		}
		return nil, "", err
	}
	t.ID, _ = res.LastInsertId()
	return t, secret, nil
}

// ListTokens returns every token, newest first.
func (s *Service) ListTokens(ctx context.Context) ([]APIToken, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, role, created_by, created_at, expires_at, last_used FROM api_tokens ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []APIToken{}
	for rows.Next() {
		var t APIToken
		var last sql.NullTime
		if err := rows.Scan(&t.ID, &t.Name, &t.Role, &t.CreatedBy, &t.CreatedAt, &t.ExpiresAt, &last); err != nil {
			return nil, err
		}
		if last.Valid {
			t.LastUsed = &last.Time
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// DeleteToken revokes a token and returns it.
func (s *Service) DeleteToken(ctx context.Context, id int64) (*APIToken, error) {
	var t APIToken
	err := s.db.QueryRowContext(ctx, `SELECT id, name, role FROM api_tokens WHERE id = ?`, id).Scan(&t.ID, &t.Name, &t.Role)
	if err != nil {
		return nil, ErrNoToken
	}
	_, err = s.db.ExecContext(ctx, `DELETE FROM api_tokens WHERE id = ?`, id)
	return &t, err
}

// LookupToken checks a bearer token and records that it was used.
func (s *Service) LookupToken(ctx context.Context, secret string) (*APIToken, error) {
	if !strings.HasPrefix(secret, TokenPrefix) {
		return nil, ErrBadToken
	}
	var t APIToken
	err := s.db.QueryRowContext(ctx, `SELECT id, name, role, expires_at FROM api_tokens WHERE token_hash = ?`, tokenHash(secret)).
		Scan(&t.ID, &t.Name, &t.Role, &t.ExpiresAt)
	if err != nil || time.Now().After(t.ExpiresAt) {
		return nil, ErrBadToken
	}
	_, _ = s.db.ExecContext(ctx, `UPDATE api_tokens SET last_used = ? WHERE id = ?`, time.Now().UTC(), t.ID)
	return &t, nil
}
