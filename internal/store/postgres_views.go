package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// VisitSalt implements Store.
func (p *Postgres) VisitSalt(ctx context.Context, day time.Time, fresh []byte) ([]byte, error) {
	d := Day(day).Format(time.DateOnly)

	if _, err := p.pool.Exec(ctx,
		`INSERT INTO login.visit_salts (day, salt) VALUES ($1, $2) ON CONFLICT (day) DO NOTHING`,
		d, fresh); err != nil {
		return nil, err
	}

	var salt []byte

	err := p.pool.QueryRow(ctx, `SELECT salt FROM login.visit_salts WHERE day = $1`, d).
		Scan(&salt)

	return salt, err
}

// RecordView implements Store.
func (p *Postgres) RecordView(ctx context.Context, v PageView, fold []byte) error {
	d := Day(v.Day).Format(time.DateOnly)

	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		if fold != nil && string(fold) != string(v.Visitor) {
			if _, err := tx.Exec(
				ctx,
				`INSERT INTO login.page_views (day, visitor, site, path, views, signed_in, not_found)
				 SELECT day, $2, site, path, views, true, not_found FROM login.page_views
				 WHERE day = $1 AND visitor = $3
				 ON CONFLICT (day, visitor, site, path) DO UPDATE
				 SET views = login.page_views.views + excluded.views, signed_in = true`,
				d,
				v.Visitor,
				fold,
			); err != nil {
				return err
			}

			if _, err := tx.Exec(ctx,
				`DELETE FROM login.page_views WHERE day = $1 AND visitor = $2`,
				d, fold); err != nil {
				return err
			}
		}

		_, err := tx.Exec(ctx,
			`INSERT INTO login.page_views (day, visitor, site, path, views, signed_in, not_found)
			 VALUES ($1, $2, $3, $4, 1, $5, $6)
			 ON CONFLICT (day, visitor, site, path) DO UPDATE
			 SET views = login.page_views.views + 1,
			     signed_in = login.page_views.signed_in OR excluded.signed_in,
			     not_found = excluded.not_found`,
			d, v.Visitor, v.Site, v.Path, v.SignedIn, v.NotFound)

		return err
	})
}

// PageViews implements Store.
func (p *Postgres) PageViews(ctx context.Context, since time.Time) ([]PageView, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT day, visitor, site, path, views, signed_in, not_found FROM login.page_views
		 WHERE day >= $1 ORDER BY day DESC, site, path, visitor`,
		Day(since).Format(time.DateOnly))
	if err != nil {
		return nil, err
	}

	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (PageView, error) {
		var v PageView

		err := r.Scan(&v.Day, &v.Visitor, &v.Site, &v.Path, &v.Views, &v.SignedIn, &v.NotFound)

		return v, err
	})
}
