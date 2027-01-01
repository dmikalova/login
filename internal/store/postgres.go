package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dmikalova/login/client"
)

// Postgres is the Store in the login schema of Postgres.
type Postgres struct {
	pool *pgxpool.Pool
}

var _ Store = (*Postgres)(nil)

// Open connects to Postgres through the Supabase transaction pooler.
func Open(ctx context.Context, databaseURL string) (*Postgres, error) {
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, errors.New("parse the database URL")
	}

	// The transaction pooler hands a different backend to each statement,
	// so a prepared statement does not survive. The simple protocol sends
	// the whole statement each time.
	cfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	cfg.ConnConfig.StatementCacheCapacity = 0
	cfg.ConnConfig.DescriptionCacheCapacity = 0

	// Cloud Run scales to zero and the pooler charges for idle connections.
	cfg.MaxConns = 4
	cfg.MaxConnIdleTime = time.Minute

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect to the database: %w", err)
	}

	if err := pool.Ping(ctx); err != nil {
		pool.Close()

		return nil, fmt.Errorf("ping the database: %w", err)
	}

	p := &Postgres{pool: pool}
	if err := p.renameRoles(ctx); err != nil {
		pool.Close()

		return nil, err
	}

	return p, nil
}

// renameRoles gives the stored roles their current names (ADR 0005). It
// changes no row that has no old name, so it is safe at each start.
func (p *Postgres) renameRoles(ctx context.Context) error {
	for old, current := range client.LegacyRoles {
		if _, err := p.pool.Exec(ctx,
			`UPDATE login.users
			SET roles = ARRAY(SELECT DISTINCT unnest(array_replace(roles, $1, $2)) ORDER BY 1)
			WHERE $1 = ANY(roles)`,
			old, current,
		); err != nil {
			return fmt.Errorf("rename the role %s: %w", old, err)
		}

		// A link that has the new name too goes, so the rename keeps the
		// key unique.
		if _, err := p.pool.Exec(ctx,
			`DELETE FROM login.discord_role_links o
			WHERE o.role = $1 AND EXISTS (
				SELECT 1 FROM login.discord_role_links n
				WHERE n.guild_id = o.guild_id AND n.discord_role_id = o.discord_role_id
					AND n.role = $2)`,
			old, current,
		); err != nil {
			return fmt.Errorf("rename the role %s of the Discord links: %w", old, err)
		}

		if _, err := p.pool.Exec(ctx,
			`UPDATE login.discord_role_links SET role = $2 WHERE role = $1`, old, current,
		); err != nil {
			return fmt.Errorf("rename the role %s of the Discord links: %w", old, err)
		}
	}

	return nil
}

// Close releases the pool.
func (p *Postgres) Close() { p.pool.Close() }

// Ping checks the connection.
func (p *Postgres) Ping(ctx context.Context) error { return p.pool.Ping(ctx) }

const identityCols = `id::text, user_id::text, provider, subject, COALESCE(email, ''),
	email_verified, COALESCE(name, ''), created_at, last_used_at`

func scanIdentity(row pgx.Row) (Identity, error) {
	var id Identity

	err := row.Scan(&id.ID, &id.UserID, &id.Provider, &id.Subject, &id.Email,
		&id.EmailVerified, &id.Name, &id.CreatedAt, &id.LastUsedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Identity{}, ErrNotFound
	}

	return id, err
}

// IdentityBySubject implements Store.
func (p *Postgres) IdentityBySubject(
	ctx context.Context,
	provider, subject string,
) (Identity, error) {
	return scanIdentity(p.pool.QueryRow(ctx,
		`SELECT `+identityCols+` FROM login.identities WHERE provider = $1 AND subject = $2`,
		provider, subject))
}

// UsersWithVerifiedEmail implements Store.
func (p *Postgres) UsersWithVerifiedEmail(ctx context.Context, email string) ([]string, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT DISTINCT user_id::text FROM login.identities
		 WHERE email = $1 AND email_verified ORDER BY 1`, email)
	if err != nil {
		return nil, err
	}

	return pgx.CollectRows(rows, pgx.RowTo[string])
}

func isUnique(err error) bool {
	var pe *pgconn.PgError

	return errors.As(err, &pe) && pe.Code == "23505"
}

func isForeignKey(err error) bool {
	var pe *pgconn.PgError

	return errors.As(err, &pe) && pe.Code == "23503"
}

func nullText(s string) *string {
	if s == "" {
		return nil
	}

	return &s
}

const insertIdentity = `INSERT INTO login.identities
	(id, user_id, provider, subject, email, email_verified, name, created_at, last_used_at)
	VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`

// CreateUser implements Store.
func (p *Postgres) CreateUser(ctx context.Context, u User, first Identity) (User, Identity, error) {
	u.ID = NewID()
	first.ID, first.UserID = NewID(), u.ID

	err := pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(
			ctx,
			`INSERT INTO login.users (id, avatar_card, avatar_crop, created_at, updated_at)
			 VALUES ($1, $2, $3, $4, $5)`,
			u.ID,
			nullText(u.AvatarCard),
			u.AvatarCrop,
			u.CreatedAt,
			u.UpdatedAt,
		); err != nil {
			return err
		}

		_, err := tx.Exec(
			ctx,
			insertIdentity,
			first.ID,
			first.UserID,
			first.Provider,
			first.Subject,
			nullText(
				first.Email,
			),
			first.EmailVerified,
			nullText(first.Name),
			first.CreatedAt,
			first.LastUsedAt,
		)

		return err
	})
	if isUnique(err) {
		return User{}, Identity{}, ErrConflict
	}

	if err != nil {
		return User{}, Identity{}, err
	}

	return u, first, nil
}

// AddIdentity implements Store.
func (p *Postgres) AddIdentity(ctx context.Context, id Identity) (Identity, error) {
	id.ID = NewID()

	_, err := p.pool.Exec(ctx, insertIdentity, id.ID, id.UserID, id.Provider, id.Subject,
		nullText(id.Email), id.EmailVerified, nullText(id.Name), id.CreatedAt, id.LastUsedAt)

	switch {
	case isUnique(err):
		return Identity{}, ErrConflict
	case isForeignKey(err):
		return Identity{}, ErrNotFound
	case err != nil:
		return Identity{}, err
	}

	return id, nil
}

// TouchIdentity implements Store.
func (p *Postgres) TouchIdentity(ctx context.Context, id Identity) error {
	tag, err := p.pool.Exec(ctx,
		`UPDATE login.identities SET email = $2, email_verified = $3, name = $4, last_used_at = $5
		 WHERE id = $1`,
		id.ID, nullText(id.Email), id.EmailVerified, nullText(id.Name), id.LastUsedAt)
	if err != nil {
		return err
	}

	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}

	return nil
}

const userCols = `id::text, COALESCE(username, ''), COALESCE(avatar_card, ''), avatar_crop,
	roles, settings, created_at, updated_at`

func scanUser(row pgx.Row) (User, error) {
	var u User

	err := row.Scan(
		&u.ID,
		&u.Username,
		&u.AvatarCard,
		&u.AvatarCrop,
		&u.Roles,
		&u.Settings,
		&u.CreatedAt,
		&u.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, ErrNotFound
	}

	u.Name = u.Username

	return u, err
}

// ValidID reports whether s has the form of a UUID, so a query never casts
// a bad string.
func ValidID(s string) bool {
	if len(s) != 36 {
		return false
	}

	for i, c := range s {
		switch {
		case i == 8 || i == 13 || i == 18 || i == 23:
			if c != '-' {
				return false
			}
		case (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'):
		default:
			return false
		}
	}

	return true
}

// User implements Store.
func (p *Postgres) User(ctx context.Context, id string) (User, error) {
	if !ValidID(id) {
		return User{}, ErrNotFound
	}

	return scanUser(p.pool.QueryRow(ctx, `SELECT `+userCols+` FROM login.users WHERE id = $1`, id))
}

// SetRoles implements Store.
func (p *Postgres) SetRoles(ctx context.Context, userID string, roles []string) error {
	if !ValidID(userID) {
		return ErrNotFound
	}

	tag, err := p.pool.Exec(
		ctx,
		`UPDATE login.users SET roles = $2, updated_at = now() WHERE id = $1`,
		userID,
		sortedRoles(roles),
	)
	if err != nil {
		return err
	}

	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}

	return nil
}

// SetSetting implements Store.
func (p *Postgres) SetSetting(ctx context.Context, userID, key, value string) error {
	if !ValidID(userID) {
		return ErrNotFound
	}

	q := `UPDATE login.users SET settings = settings || jsonb_build_object($2::text, $3::text),
		updated_at = now() WHERE id = $1`
	if value == "" {
		q = `UPDATE login.users SET settings = settings - $2::text, updated_at = now() WHERE id = $1`
	}

	args := []any{userID, key}
	if value != "" {
		args = append(args, value)
	}

	tag, err := p.pool.Exec(ctx, q, args...)
	if err != nil {
		return err
	}

	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}

	return nil
}

// UpdateUser implements Store.
func (p *Postgres) UpdateUser(ctx context.Context, u User) error {
	tag, err := p.pool.Exec(
		ctx,
		`UPDATE login.users SET avatar_card = $2, avatar_crop = $3, updated_at = $4,
		 username = $5 WHERE id = $1`,
		u.ID,
		nullText(u.AvatarCard),
		u.AvatarCrop,
		u.UpdatedAt,
		nullText(u.Username),
	)
	if isUnique(err) {
		return ErrUsernameTaken
	}

	if err != nil {
		return err
	}

	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}

	return nil
}

// Identities implements Store.
func (p *Postgres) Identities(ctx context.Context, userID string) ([]Identity, error) {
	rows, err := p.pool.Query(
		ctx,
		`SELECT `+identityCols+` FROM login.identities WHERE user_id = $1 ORDER BY created_at`,
		userID,
	)
	if err != nil {
		return nil, err
	}

	return pgx.CollectRows(
		rows,
		func(r pgx.CollectableRow) (Identity, error) { return scanIdentity(r) },
	)
}

// DeleteIdentity implements Store. The delete and the count are one
// statement, so two deletes at once cannot remove the last two identities.
func (p *Postgres) DeleteIdentity(ctx context.Context, userID, identityID string) error {
	if !ValidID(identityID) || !ValidID(userID) {
		return ErrNotFound
	}

	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		// Lock the user row so that two deletes run one after the other.
		var n int
		if err := tx.QueryRow(ctx,
			`SELECT count(*) FROM login.identities WHERE user_id = (
			   SELECT id FROM login.users WHERE id = $1 FOR UPDATE)`, userID).Scan(&n); err != nil {
			return err
		}

		var owner string

		err := tx.QueryRow(ctx, `SELECT user_id::text FROM login.identities WHERE id = $1`, identityID).
			Scan(&owner)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && owner != userID) {
			return ErrNotFound
		}

		if err != nil {
			return err
		}

		if n <= 1 {
			return ErrLastIdentity
		}

		_, err = tx.Exec(
			ctx,
			`DELETE FROM login.identities WHERE id = $1 AND user_id = $2`,
			identityID,
			userID,
		)

		return err
	})
}

// DeleteUser implements Store. The foreign keys delete the identities,
// the sessions, the refresh tokens, the personal tokens and the link tokens.
// The email tokens of the user's addresses go in the same transaction.
func (p *Postgres) DeleteUser(ctx context.Context, id string) error {
	if !ValidID(id) {
		return ErrNotFound
	}

	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx,
			`DELETE FROM login.email_tokens WHERE email IN (
			   SELECT email FROM login.identities WHERE user_id = $1 AND email IS NOT NULL)`, id); err != nil {
			return err
		}

		tag, err := tx.Exec(ctx, `DELETE FROM login.users WHERE id = $1`, id)
		if err != nil {
			return err
		}

		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}

		return nil
	})
}

// FindUsers implements Store.
func (p *Postgres) FindUsers(ctx context.Context, query string) ([]User, error) {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return nil, nil
	}

	var (
		rows pgx.Rows
		err  error
	)

	if ValidID(q) {
		rows, err = p.pool.Query(ctx, `SELECT `+userCols+` FROM login.users WHERE id = $1`, q)
	} else {
		rows, err = p.pool.Query(ctx,
			`SELECT `+userCols+` FROM login.users WHERE id IN (
			   SELECT user_id FROM login.identities WHERE email = $1) OR lower(username) = $1
			 ORDER BY created_at LIMIT 20`, q)
	}

	if err != nil {
		return nil, err
	}

	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (User, error) { return scanUser(r) })
}

// UsersWithRole implements Store.
func (p *Postgres) UsersWithRole(ctx context.Context, role string) ([]User, error) {
	rows, err := p.pool.Query(
		ctx,
		`SELECT `+userCols+` FROM login.users WHERE $1 = ANY(roles) ORDER BY lower(username), id`,
		role,
	)
	if err != nil {
		return nil, err
	}

	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (User, error) { return scanUser(r) })
}

// UserCount implements Store.
func (p *Postgres) UserCount(ctx context.Context) (int, error) {
	var n int

	err := p.pool.QueryRow(ctx, `SELECT count(*) FROM login.users`).Scan(&n)

	return n, err
}

// CreateSession implements Store.
func (p *Postgres) CreateSession(ctx context.Context, s Session, refreshHash []byte) error {
	err := pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(
			ctx,
			`INSERT INTO login.sessions (id, user_id, provider, auth_time, created_at, last_used_at, expires_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7)`,
			s.ID,
			s.UserID,
			s.Provider,
			s.AuthTime,
			s.CreatedAt,
			s.LastUsedAt,
			s.ExpiresAt,
		); err != nil {
			return err
		}

		_, err := tx.Exec(
			ctx,
			`INSERT INTO login.refresh_tokens (token_hash, session_id, created_at) VALUES ($1, $2, $3)`,
			refreshHash,
			s.ID,
			s.CreatedAt,
		)

		return err
	})
	if isForeignKey(err) {
		return ErrNotFound
	}

	return err
}

const sessionCols = `id::text, user_id::text, provider, auth_time, created_at, last_used_at, expires_at,
	COALESCE(revoked_at, 'epoch'::timestamptz)`

func scanSession(row pgx.Row) (Session, error) {
	var s Session

	err := row.Scan(&s.ID, &s.UserID, &s.Provider, &s.AuthTime, &s.CreatedAt, &s.LastUsedAt,
		&s.ExpiresAt, &s.RevokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Session{}, ErrNotFound
	}

	if s.RevokedAt.Unix() == 0 {
		s.RevokedAt = time.Time{}
	}

	return s, err
}

// Session implements Store.
func (p *Postgres) Session(ctx context.Context, id string) (Session, error) {
	if !ValidID(id) {
		return Session{}, ErrNotFound
	}

	return scanSession(
		p.pool.QueryRow(ctx, `SELECT `+sessionCols+` FROM login.sessions WHERE id = $1`, id),
	)
}

// Sessions implements Store.
func (p *Postgres) Sessions(ctx context.Context, userID string) ([]Session, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT `+sessionCols+` FROM login.sessions WHERE user_id = $1 ORDER BY created_at`, userID)
	if err != nil {
		return nil, err
	}

	return pgx.CollectRows(
		rows,
		func(r pgx.CollectableRow) (Session, error) { return scanSession(r) },
	)
}

// RotateRefresh implements Store. It locks the token row, so two uses at
// once run one after the other.
func (p *Postgres) RotateRefresh(
	ctx context.Context,
	oldHash, newHash []byte,
	now time.Time,
	grace, lifetime time.Duration,
) (Session, Rotation, error) {
	var (
		s   Session
		rot Rotation
	)

	err := pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		var (
			sid  string
			used *time.Time
		)

		err := tx.QueryRow(
			ctx,
			`SELECT session_id::text, used_at FROM login.refresh_tokens WHERE token_hash = $1 FOR UPDATE`,
			oldHash,
		).Scan(&sid, &used)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}

		if err != nil {
			return err
		}

		s, err = scanSession(tx.QueryRow(ctx,
			`SELECT `+sessionCols+` FROM login.sessions WHERE id = $1 FOR UPDATE`, sid))
		if err != nil {
			return err
		}

		if !s.Active(now) {
			return ErrNotFound
		}

		rot = Rotated

		switch {
		case used != nil && now.Sub(*used) > grace:
			return ErrReused
		case used != nil:
			rot = Raced
		default:
			if _, err := tx.Exec(
				ctx,
				`UPDATE login.refresh_tokens SET used_at = $2 WHERE token_hash = $1`,
				oldHash,
				now,
			); err != nil {
				return err
			}
		}

		if _, err := tx.Exec(
			ctx,
			`INSERT INTO login.refresh_tokens (token_hash, session_id, created_at) VALUES ($1, $2, $3)`,
			newHash,
			sid,
			now,
		); err != nil {
			return err
		}

		s.LastUsedAt, s.ExpiresAt = now, now.Add(lifetime)
		_, err = tx.Exec(ctx,
			`UPDATE login.sessions SET last_used_at = $2, expires_at = $3 WHERE id = $1`,
			sid, s.LastUsedAt, s.ExpiresAt)

		return err
	})

	// BeginFunc rolls back on an error, so the revocation of a reused
	// token runs after it, in its own statement.
	if errors.Is(err, ErrReused) {
		return Session{}, 0, p.revokeReused(ctx, oldHash, now)
	}

	if err != nil {
		return Session{}, 0, err
	}

	return s, rot, nil
}

func (p *Postgres) revokeReused(ctx context.Context, oldHash []byte, now time.Time) error {
	_, err := p.pool.Exec(ctx,
		`UPDATE login.sessions SET revoked_at = $2
		 WHERE id = (SELECT session_id FROM login.refresh_tokens WHERE token_hash = $1)
		   AND revoked_at IS NULL`, oldHash, now)
	if err != nil {
		return err
	}

	return ErrReused
}

// UseLongToken implements Store.
func (p *Postgres) UseLongToken(
	ctx context.Context,
	hash []byte,
	provider string,
	now time.Time,
	lifetime time.Duration,
) (Session, error) {
	return scanSession(p.pool.QueryRow(
		ctx,
		`UPDATE login.sessions s SET last_used_at = $3, expires_at = $4
		FROM login.refresh_tokens t
		WHERE t.token_hash = $1 AND t.used_at IS NULL AND t.session_id = s.id
			AND s.provider = $2 AND s.revoked_at IS NULL AND s.expires_at > $3
		RETURNING s.id::text, s.user_id::text, s.provider, s.auth_time, s.created_at,
			s.last_used_at, s.expires_at, COALESCE(s.revoked_at, 'epoch'::timestamptz)`,
		hash,
		provider,
		now,
		now.Add(lifetime),
	))
}

// RevokeSession implements Store.
func (p *Postgres) RevokeSession(ctx context.Context, id string, now time.Time) error {
	if !ValidID(id) {
		return nil
	}

	_, err := p.pool.Exec(ctx,
		`UPDATE login.sessions SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL`, id, now)

	return err
}

// RevokeUserSessions implements Store.
func (p *Postgres) RevokeUserSessions(ctx context.Context, userID string, now time.Time) error {
	_, err := p.pool.Exec(
		ctx,
		`UPDATE login.sessions SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL`,
		userID,
		now,
	)

	return err
}

// CreateEmailToken implements Store.
func (p *Postgres) CreateEmailToken(ctx context.Context, t EmailToken) error {
	_, err := p.pool.Exec(
		ctx,
		`INSERT INTO login.email_tokens
		 (token_hash, email, intent, link_user_id, bind_hash, return_url, created_at, expires_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		t.Hash,
		t.Email,
		t.Intent,
		nullText(t.LinkUserID),
		t.BindHash,
		t.ReturnURL,
		t.CreatedAt,
		t.ExpiresAt,
	)

	return err
}

// CountEmailTokens implements Store.
func (p *Postgres) CountEmailTokens(
	ctx context.Context,
	email string,
	since time.Time,
) (int, error) {
	var n int

	err := p.pool.QueryRow(
		ctx,
		`SELECT count(*) FROM login.email_tokens WHERE email = $1 AND created_at >= $2`,
		email,
		since,
	).Scan(&n)

	return n, err
}

// ConsumeEmailToken implements Store. The update is the check, so a token
// works once even with two requests at once.
func (p *Postgres) ConsumeEmailToken(
	ctx context.Context,
	hash []byte,
	now time.Time,
) (EmailToken, error) {
	t := EmailToken{Hash: hash}

	err := p.pool.QueryRow(
		ctx,
		`UPDATE login.email_tokens SET used_at = $2
		 WHERE token_hash = $1 AND used_at IS NULL AND expires_at > $2
		 RETURNING email, intent, COALESCE(link_user_id::text, ''), bind_hash, return_url, created_at, expires_at`,
		hash,
		now,
	).Scan(&t.Email, &t.Intent, &t.LinkUserID, &t.BindHash, &t.ReturnURL, &t.CreatedAt, &t.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return EmailToken{}, ErrNotFound
	}

	return t, err
}

// SpendChallenge implements Store.
func (p *Postgres) SpendChallenge(
	ctx context.Context,
	hash []byte,
	expires time.Time,
) (bool, error) {
	tag, err := p.pool.Exec(
		ctx,
		`INSERT INTO login.pow_spent (challenge_hash, expires_at) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
		hash,
		expires,
	)
	if err != nil {
		return false, err
	}

	return tag.RowsAffected() == 1, nil
}

// SigningKeys implements Store. The newest key is first.
func (p *Postgres) SigningKeys(ctx context.Context) ([]SigningKey, error) {
	rows, err := p.pool.Query(
		ctx,
		`SELECT kid, public_key, private_key_enc, created_at FROM login.signing_keys ORDER BY created_at DESC`,
	)
	if err != nil {
		return nil, err
	}

	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (SigningKey, error) {
		var k SigningKey

		err := r.Scan(&k.Kid, &k.Public, &k.PrivateEnc, &k.CreatedAt)

		return k, err
	})
}

// AddSigningKey implements Store.
func (p *Postgres) AddSigningKey(ctx context.Context, k SigningKey) error {
	_, err := p.pool.Exec(
		ctx,
		`INSERT INTO login.signing_keys (kid, public_key, private_key_enc, created_at) VALUES ($1, $2, $3, $4)`,
		k.Kid,
		k.Public,
		k.PrivateEnc,
		k.CreatedAt,
	)

	return err
}

// DeleteSigningKeysBefore implements Store.
func (p *Postgres) DeleteSigningKeysBefore(ctx context.Context, t time.Time) error {
	_, err := p.pool.Exec(ctx, `DELETE FROM login.signing_keys WHERE created_at < $1`, t)

	return err
}

// Audit implements Store.
func (p *Postgres) Audit(ctx context.Context, e AuditEntry) error {
	detail, err := json.Marshal(e.Detail)
	if err != nil {
		return err
	}

	if e.Detail == nil {
		detail = []byte("{}")
	}

	_, err = p.pool.Exec(
		ctx,
		`INSERT INTO login.audit_log (at, actor_id, action, target_id, detail) VALUES ($1, $2, $3, $4, $5)`,
		e.At,
		nullText(e.ActorID),
		e.Action,
		nullText(e.TargetID),
		string(detail),
	)

	return err
}

const auditCols = `id, at, COALESCE(actor_id::text, ''), action, COALESCE(target_id::text, ''), detail::text`

func scanAudit(r pgx.CollectableRow) (AuditEntry, error) {
	var (
		e      AuditEntry
		detail string
	)

	if err := r.Scan(&e.ID, &e.At, &e.ActorID, &e.Action, &e.TargetID, &detail); err != nil {
		return e, err
	}

	err := json.Unmarshal([]byte(detail), &e.Detail)

	return e, err
}

// AuditFor implements Store.
func (p *Postgres) AuditFor(ctx context.Context, userID string) ([]AuditEntry, error) {
	rows, err := p.pool.Query(
		ctx,
		`SELECT `+auditCols+` FROM login.audit_log WHERE target_id = $1 OR actor_id = $1 ORDER BY id`,
		userID,
	)
	if err != nil {
		return nil, err
	}

	return pgx.CollectRows(rows, scanAudit)
}

// RecentAudit implements Store.
func (p *Postgres) RecentAudit(ctx context.Context, limit int) ([]AuditEntry, error) {
	rows, err := p.pool.Query(
		ctx,
		`SELECT `+auditCols+` FROM login.audit_log ORDER BY id DESC LIMIT $1`,
		limit,
	)
	if err != nil {
		return nil, err
	}

	return pgx.CollectRows(rows, scanAudit)
}

// DomainAudit implements Store.
func (p *Postgres) DomainAudit(
	ctx context.Context,
	domain string,
	limit int,
) ([]AuditEntry, error) {
	rows, err := p.pool.Query(
		ctx,
		`SELECT `+auditCols+` FROM login.audit_log
		WHERE COALESCE(detail->>'`+AuditDomain+`', '') = $1 ORDER BY id DESC LIMIT $2`,
		domain,
		limit,
	)
	if err != nil {
		return nil, err
	}

	return pgx.CollectRows(rows, scanAudit)
}

// CountEvent implements Store.
func (p *Postgres) CountEvent(ctx context.Context, day time.Time, provider, kind string) error {
	_, err := p.pool.Exec(ctx,
		`INSERT INTO login.daily_counts (day, provider, kind, count) VALUES ($1, $2, $3, 1)
		 ON CONFLICT (day, provider, kind) DO UPDATE SET count = login.daily_counts.count + 1`,
		Day(day).Format(time.DateOnly), provider, kind)

	return err
}

// DailyCounts implements Store.
func (p *Postgres) DailyCounts(ctx context.Context, since time.Time) ([]DailyCount, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT day, provider, kind, count FROM login.daily_counts WHERE day >= $1
		 ORDER BY day DESC, provider, kind`, Day(since).Format(time.DateOnly))
	if err != nil {
		return nil, err
	}

	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (DailyCount, error) {
		var c DailyCount

		err := r.Scan(&c.Day, &c.Provider, &c.Kind, &c.Count)

		return c, err
	})
}

// Cleanup implements Store.
func (p *Postgres) Cleanup(ctx context.Context, now time.Time) error {
	stmts := []struct {
		sql string
		arg any
	}{
		{`DELETE FROM login.email_tokens WHERE expires_at < $1`, now.Add(-EmailTokenRetention)},
		{`DELETE FROM login.pow_spent WHERE expires_at < $1`, now},
		{
			`DELETE FROM login.sessions WHERE COALESCE(revoked_at, expires_at) < $1`,
			now.Add(-SessionRetention),
		},
		{
			`DELETE FROM login.personal_tokens WHERE expires_at < $1`,
			now.Add(-PersonalTokenRetention),
		},
		{`DELETE FROM login.visit_salts WHERE day < $1`, Day(now).Format(time.DateOnly)},
		{
			`DELETE FROM login.page_views WHERE day < $1`,
			Day(now.Add(-PageViewRetention)).Format(time.DateOnly),
		},
		{
			`DELETE FROM login.query_errors WHERE day < $1`,
			Day(now.Add(-QueryErrorRetention)).Format(time.DateOnly),
		},
		{`DELETE FROM login.inbox_items WHERE resolved_at < $1`, now.Add(-InboxRetention)},
	}

	for _, s := range stmts {
		if _, err := p.pool.Exec(ctx, s.sql, s.arg); err != nil {
			return err
		}
	}

	return nil
}

// UsersToRename implements Store.
func (p *Postgres) UsersToRename(ctx context.Context) ([]User, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT `+userCols+` FROM login.users
		 WHERE username IS NULL ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}

	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (User, error) { return scanUser(r) })
}
