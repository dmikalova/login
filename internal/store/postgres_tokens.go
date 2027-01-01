package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

const tokenCols = `id::text, user_id::text, name, scope, created_at,
	COALESCE(last_used_at, 'epoch'::timestamptz), expires_at`

func scanPersonalToken(row pgx.Row) (PersonalToken, error) {
	var t PersonalToken

	err := row.Scan(
		&t.ID, &t.UserID, &t.Name, &t.Scope, &t.CreatedAt, &t.LastUsedAt, &t.ExpiresAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return PersonalToken{}, ErrNotFound
	}

	if t.LastUsedAt.Unix() == 0 {
		t.LastUsedAt = time.Time{}
	}

	return t, err
}

// CreatePersonalToken implements Store.
func (p *Postgres) CreatePersonalToken(ctx context.Context, t PersonalToken, hash []byte) error {
	_, err := p.pool.Exec(
		ctx,
		`INSERT INTO login.personal_tokens (id, user_id, token_hash, name, scope, created_at, expires_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		t.ID,
		t.UserID,
		hash,
		t.Name,
		t.Scope,
		t.CreatedAt,
		t.ExpiresAt,
	)
	if isForeignKey(err) {
		return ErrNotFound
	}

	return err
}

// PersonalTokens implements Store.
func (p *Postgres) PersonalTokens(ctx context.Context, userID string) ([]PersonalToken, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT `+tokenCols+` FROM login.personal_tokens WHERE user_id = $1
		 ORDER BY created_at DESC, id`, userID)
	if err != nil {
		return nil, err
	}

	return pgx.CollectRows(
		rows,
		func(r pgx.CollectableRow) (PersonalToken, error) { return scanPersonalToken(r) },
	)
}

// UsePersonalToken implements Store.
func (p *Postgres) UsePersonalToken(
	ctx context.Context,
	hash []byte,
	now time.Time,
) (PersonalToken, error) {
	return scanPersonalToken(p.pool.QueryRow(ctx,
		`UPDATE login.personal_tokens SET last_used_at = $2
		 WHERE token_hash = $1 AND expires_at > $2
		 RETURNING `+tokenCols, hash, now))
}

// DeletePersonalToken implements Store.
func (p *Postgres) DeletePersonalToken(
	ctx context.Context,
	userID, id string,
) (PersonalToken, error) {
	if !validID(id) {
		return PersonalToken{}, ErrNotFound
	}

	return scanPersonalToken(p.pool.QueryRow(ctx,
		`DELETE FROM login.personal_tokens WHERE id = $1 AND user_id = $2
		 RETURNING `+tokenCols, id, userID))
}

// DeletePersonalTokens implements Store.
func (p *Postgres) DeletePersonalTokens(ctx context.Context, userID string) error {
	_, err := p.pool.Exec(ctx, `DELETE FROM login.personal_tokens WHERE user_id = $1`, userID)

	return err
}
