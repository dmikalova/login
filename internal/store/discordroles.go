package store

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"
)

// DiscordGuild is a Discord server whose roles give site roles (ADR 0007).
type DiscordGuild struct {
	ID   string
	Name string
	// Enabled is false for a server that gives no roles but keeps its links.
	Enabled   bool
	CreatedAt time.Time
}

// DiscordRoleLink gives a site role to the members of a server with a
// Discord role.
type DiscordRoleLink struct {
	GuildID       string
	DiscordRoleID string
	// DiscordRoleName is the name of the Discord role when the link was
	// made, for the admin hub.
	DiscordRoleName string
	Role            string
}

func compareLinks(a, b DiscordRoleLink) int {
	return cmp.Or(
		strings.Compare(a.GuildID, b.GuildID),
		strings.Compare(strings.ToLower(a.DiscordRoleName), strings.ToLower(b.DiscordRoleName)),
		strings.Compare(a.DiscordRoleID, b.DiscordRoleID),
		strings.Compare(a.Role, b.Role),
	)
}

// DiscordGuilds implements Store.
func (m *Memory) DiscordGuilds(_ context.Context) ([]DiscordGuild, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	out := make([]DiscordGuild, 0, len(m.guilds))
	for _, g := range m.guilds {
		out = append(out, g)
	}

	slices.SortFunc(out, func(a, b DiscordGuild) int {
		return cmp.Or(strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)),
			strings.Compare(a.ID, b.ID))
	})

	return out, nil
}

// SaveDiscordGuild implements Store.
func (m *Memory) SaveDiscordGuild(_ context.Context, g DiscordGuild) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if old, ok := m.guilds[g.ID]; ok {
		g.CreatedAt = old.CreatedAt
	}

	m.guilds[g.ID] = g

	return nil
}

// DeleteDiscordGuild implements Store.
func (m *Memory) DeleteDiscordGuild(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	delete(m.guilds, id)
	m.links = slices.DeleteFunc(m.links, func(l DiscordRoleLink) bool { return l.GuildID == id })

	return nil
}

// DiscordRoleLinks implements Store.
func (m *Memory) DiscordRoleLinks(_ context.Context) ([]DiscordRoleLink, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	out := slices.Clone(m.links)
	slices.SortFunc(out, compareLinks)

	return out, nil
}

// AddDiscordRoleLink implements Store.
func (m *Memory) AddDiscordRoleLink(_ context.Context, l DiscordRoleLink) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.guilds[l.GuildID]; !ok {
		return ErrNotFound
	}

	for _, x := range m.links {
		if x.GuildID == l.GuildID && x.DiscordRoleID == l.DiscordRoleID && x.Role == l.Role {
			return nil
		}
	}

	m.links = append(m.links, l)

	return nil
}

// DeleteDiscordRoleLink implements Store.
func (m *Memory) DeleteDiscordRoleLink(_ context.Context, l DiscordRoleLink) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.links = slices.DeleteFunc(m.links, func(x DiscordRoleLink) bool {
		return x.GuildID == l.GuildID && x.DiscordRoleID == l.DiscordRoleID && x.Role == l.Role
	})

	return nil
}
