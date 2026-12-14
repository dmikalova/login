package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

const inboxColumns = `id, kind, site, title, body, fields, COALESCE(account_id::text, ''),
	follow_up, created_at, resolved_at, COALESCE(resolved_by::text, ''), snoozed_until`

// The conditions of an open item and of a snoozed item.
const (
	whereOpen    = `resolved_at IS NULL AND (snoozed_until IS NULL OR snoozed_until <= now())`
	whereSnoozed = `resolved_at IS NULL AND snoozed_until > now()`
)

// AddInboxItem implements Store.
func (p *Postgres) AddInboxItem(ctx context.Context, it InboxItem) (int64, error) {
	fields := it.Fields
	if fields == nil {
		fields = []InboxField{}
	}

	raw, err := json.Marshal(fields)
	if err != nil {
		return 0, err
	}

	var account *string
	if validID(it.AccountID) {
		account = &it.AccountID
	}

	var id int64

	// The sub-select keeps only an account that exists: the foreign key
	// would refuse the row for a deleted account.
	err = p.pool.QueryRow(
		ctx,
		`INSERT INTO login.inbox_items (kind, site, title, body, fields, account_id, follow_up, created_at)
		 VALUES ($1, $2, $3, $4, $5, (SELECT id FROM login.users WHERE id = $6::uuid), $7, $8)
		 RETURNING id`,
		it.Kind,
		it.Site,
		it.Title,
		it.Body,
		string(raw),
		account,
		it.FollowUp,
		it.CreatedAt,
	).
		Scan(&id)

	return id, err
}

// InboxItem implements Store.
func (p *Postgres) InboxItem(ctx context.Context, id int64) (InboxItem, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT `+inboxColumns+` FROM login.inbox_items WHERE id = $1`, id)
	if err != nil {
		return InboxItem{}, err
	}

	it, err := pgx.CollectExactlyOneRow(rows, scanInbox)
	if errors.Is(err, pgx.ErrNoRows) {
		return InboxItem{}, ErrNotFound
	}

	return it, err
}

// InboxItems implements Store.
func (p *Postgres) InboxItems(ctx context.Context, f InboxFilter, limit int) ([]InboxItem, error) {
	where := ""

	switch f {
	case InboxOpen:
		where = "WHERE " + whereOpen
	case InboxSnoozed:
		where = "WHERE " + whereSnoozed
	case InboxDone:
		where = "WHERE resolved_at IS NOT NULL"
	case InboxAll:
	}

	rows, err := p.pool.Query(ctx,
		`SELECT `+inboxColumns+` FROM login.inbox_items `+where+`
		 ORDER BY resolved_at IS NOT NULL, created_at DESC, id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}

	return pgx.CollectRows(rows, scanInbox)
}

// InboxItemsFor implements Store.
func (p *Postgres) InboxItemsFor(ctx context.Context, accountID string) ([]InboxItem, error) {
	if !validID(accountID) {
		return nil, nil
	}

	rows, err := p.pool.Query(ctx,
		`SELECT `+inboxColumns+` FROM login.inbox_items WHERE account_id = $1
		 ORDER BY created_at DESC, id DESC`, accountID)
	if err != nil {
		return nil, err
	}

	return pgx.CollectRows(rows, scanInbox)
}

// OpenInboxCount implements Store.
func (p *Postgres) OpenInboxCount(ctx context.Context) (int, error) {
	var n int

	err := p.pool.QueryRow(ctx,
		`SELECT count(*) FROM login.inbox_items WHERE `+whereOpen).Scan(&n)

	return n, err
}

// ResolveInboxItem implements Store.
func (p *Postgres) ResolveInboxItem(ctx context.Context, id int64, by string, at time.Time) error {
	var (
		when *time.Time
		who  *string
	)

	if !at.IsZero() {
		when = &at

		if validID(by) {
			who = &by
		}
	}

	tag, err := p.pool.Exec(ctx,
		`UPDATE login.inbox_items SET resolved_at = $2, resolved_by = $3 WHERE id = $1`,
		id, when, who)
	if err != nil {
		return err
	}

	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}

	return nil
}

// SnoozeInboxItem implements Store.
func (p *Postgres) SnoozeInboxItem(ctx context.Context, id int64, until time.Time) error {
	var when *time.Time
	if !until.IsZero() {
		when = &until
	}

	tag, err := p.pool.Exec(ctx,
		`UPDATE login.inbox_items SET snoozed_until = $2 WHERE id = $1`, id, when)
	if err != nil {
		return err
	}

	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}

	return nil
}

func scanInbox(r pgx.CollectableRow) (InboxItem, error) {
	var (
		it       InboxItem
		raw      []byte
		resolved *time.Time
		snoozed  *time.Time
	)

	if err := r.Scan(&it.ID, &it.Kind, &it.Site, &it.Title, &it.Body, &raw, &it.AccountID,
		&it.FollowUp, &it.CreatedAt, &resolved, &it.ResolvedBy, &snoozed); err != nil {
		return InboxItem{}, err
	}

	if err := json.Unmarshal(raw, &it.Fields); err != nil {
		return InboxItem{}, err
	}

	if resolved != nil {
		it.ResolvedAt = *resolved
	}

	if snoozed != nil {
		it.SnoozedUntil = *snoozed
	}

	return it, nil
}
