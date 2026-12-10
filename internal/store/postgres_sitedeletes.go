package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// AddSiteDeletes implements Store.
func (p *Postgres) AddSiteDeletes(
	ctx context.Context,
	userID string,
	sites []string,
	now time.Time,
) error {
	if !validID(userID) {
		return ErrNotFound
	}

	b := &pgx.Batch{}
	for _, s := range sites {
		b.Queue(
			`INSERT INTO login.site_deletes (user_id, site, created_at, next_at)
			 VALUES ($1, $2, $3, $3) ON CONFLICT (user_id, site) DO NOTHING`,
			userID, s, now)
	}

	return p.pool.SendBatch(ctx, b).Close()
}

// SiteDeletes implements Store.
func (p *Postgres) SiteDeletes(
	ctx context.Context,
	due time.Time,
	limit int,
) ([]SiteDelete, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT user_id::text, site, created_at, attempts, next_at, last_error
		 FROM login.site_deletes WHERE next_at <= $1
		 ORDER BY next_at, user_id, site LIMIT $2`,
		due, max(limit, 0))
	if err != nil {
		return nil, err
	}

	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (SiteDelete, error) {
		var d SiteDelete

		err := r.Scan(&d.UserID, &d.Site, &d.CreatedAt, &d.Attempts, &d.NextAt, &d.LastError)

		return d, err
	})
}

// FinishSiteDelete implements Store.
func (p *Postgres) FinishSiteDelete(ctx context.Context, userID, site string) error {
	if !validID(userID) {
		return ErrNotFound
	}

	_, err := p.pool.Exec(ctx,
		`DELETE FROM login.site_deletes WHERE user_id = $1 AND site = $2`, userID, site)

	return err
}

// FailSiteDelete implements Store.
func (p *Postgres) FailSiteDelete(ctx context.Context, d SiteDelete) error {
	if !validID(d.UserID) {
		return ErrNotFound
	}

	tag, err := p.pool.Exec(ctx,
		`UPDATE login.site_deletes SET attempts = $3, next_at = $4, last_error = $5
		 WHERE user_id = $1 AND site = $2`,
		d.UserID, d.Site, d.Attempts, d.NextAt, d.LastError)
	if err != nil {
		return err
	}

	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}

	return nil
}
