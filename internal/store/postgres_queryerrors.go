package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// AddQueryErrors implements Store.
func (p *Postgres) AddQueryErrors(ctx context.Context, errs []QueryError) error {
	b := &pgx.Batch{}
	for _, e := range errs {
		b.Queue(
			`INSERT INTO login.query_errors (day, site, message, field, count, example)
			 VALUES ($1, $2, $3, $4, $5, $6)
			 ON CONFLICT (day, site, message, field) DO UPDATE
			 SET count = login.query_errors.count + excluded.count, example = excluded.example`,
			Day(e.Day).Format(time.DateOnly), e.Site, e.Message, e.Field, e.Count, e.Example)
	}

	return p.pool.SendBatch(ctx, b).Close()
}

// QueryErrors implements Store.
func (p *Postgres) QueryErrors(ctx context.Context, since time.Time) ([]QueryError, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT day, site, message, field, count, example FROM login.query_errors
		 WHERE day >= $1 ORDER BY day DESC, site, message, field`,
		Day(since).Format(time.DateOnly))
	if err != nil {
		return nil, err
	}

	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (QueryError, error) {
		var e QueryError

		err := r.Scan(&e.Day, &e.Site, &e.Message, &e.Field, &e.Count, &e.Example)

		return e, err
	})
}
