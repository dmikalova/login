package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// DiscordGuilds implements Store.
func (p *Postgres) DiscordGuilds(ctx context.Context) ([]DiscordGuild, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT guild_id, name, enabled, created_at FROM login.discord_guilds
		 ORDER BY lower(name), guild_id`)
	if err != nil {
		return nil, err
	}

	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (DiscordGuild, error) {
		var g DiscordGuild

		err := r.Scan(&g.ID, &g.Name, &g.Enabled, &g.CreatedAt)

		return g, err
	})
}

// SaveDiscordGuild implements Store.
func (p *Postgres) SaveDiscordGuild(ctx context.Context, g DiscordGuild) error {
	_, err := p.pool.Exec(ctx,
		`INSERT INTO login.discord_guilds (guild_id, name, enabled) VALUES ($1, $2, $3)
		 ON CONFLICT (guild_id) DO UPDATE SET name = $2, enabled = $3`,
		g.ID, g.Name, g.Enabled)

	return err
}

// DeleteDiscordGuild implements Store.
func (p *Postgres) DeleteDiscordGuild(ctx context.Context, id string) error {
	_, err := p.pool.Exec(ctx, `DELETE FROM login.discord_guilds WHERE guild_id = $1`, id)

	return err
}

// DiscordRoleLinks implements Store.
func (p *Postgres) DiscordRoleLinks(ctx context.Context) ([]DiscordRoleLink, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT guild_id, discord_role_id, discord_role_name, role
		 FROM login.discord_role_links
		 ORDER BY guild_id, lower(discord_role_name), discord_role_id, role`)
	if err != nil {
		return nil, err
	}

	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (DiscordRoleLink, error) {
		var l DiscordRoleLink

		err := r.Scan(&l.GuildID, &l.DiscordRoleID, &l.DiscordRoleName, &l.Role)

		return l, err
	})
}

// AddDiscordRoleLink implements Store.
func (p *Postgres) AddDiscordRoleLink(ctx context.Context, l DiscordRoleLink) error {
	_, err := p.pool.Exec(ctx,
		`INSERT INTO login.discord_role_links (guild_id, discord_role_id, discord_role_name, role)
		 VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`,
		l.GuildID, l.DiscordRoleID, l.DiscordRoleName, l.Role)

	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23503" {
		return ErrNotFound
	}

	return err
}

// DeleteDiscordRoleLink implements Store.
func (p *Postgres) DeleteDiscordRoleLink(ctx context.Context, l DiscordRoleLink) error {
	_, err := p.pool.Exec(ctx,
		`DELETE FROM login.discord_role_links
		 WHERE guild_id = $1 AND discord_role_id = $2 AND role = $3`,
		l.GuildID, l.DiscordRoleID, l.Role)

	return err
}
