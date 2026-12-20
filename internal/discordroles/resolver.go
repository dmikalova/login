package discordroles

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/dmikalova/login/client"
	"github.com/dmikalova/login/internal/store"
)

// The ages of a cached member.
const (
	// FreshFor is the age until the resolver asks Discord again.
	FreshFor = time.Minute
	// StaleFor is the oldest member that the resolver uses when Discord
	// fails. After it, the server gives no roles until Discord answers.
	StaleFor = time.Hour
	// maxCached is the size at which the resolver drops the old members.
	maxCached = 4096
)

// Store is the part of the store that the resolver reads.
type Store interface {
	DiscordGuilds(ctx context.Context) ([]store.DiscordGuild, error)
	DiscordRoleLinks(ctx context.Context) ([]store.DiscordRoleLink, error)
	Identities(ctx context.Context, userID string) ([]store.Identity, error)
}

// Resolver gives the site roles of the Discord roles of a user.
type Resolver struct {
	API   *API
	Store Store
	Now   func() time.Time

	mu      sync.Mutex
	members map[memberKey]member
}

type memberKey struct{ guild, user string }

type member struct {
	roles []string
	at    time.Time
}

// Roles returns the site roles that the Discord roles of the user give, in
// the enabled servers. A user without a Discord identity gets none. An error
// names the lookups that failed: the roles of the other lookups are still
// in the result.
func (r *Resolver) Roles(ctx context.Context, userID string) ([]string, error) {
	if r == nil || !r.API.On() {
		return nil, nil
	}

	links, err := r.links(ctx)
	if err != nil || len(links) == 0 {
		return nil, err
	}

	ids, err := r.Store.Identities(ctx, userID)
	if err != nil {
		return nil, err
	}

	var (
		out  []string
		errs []error
	)

	for _, id := range ids {
		if id.Provider != store.ProviderDiscord {
			continue
		}

		for guild, byRole := range links {
			roles, err := r.member(ctx, guild, id.Subject)
			if err != nil {
				errs = append(errs, err)
			}

			for _, dr := range roles {
				out = append(out, byRole[dr]...)
			}
		}
	}

	slices.Sort(out)

	return slices.Compact(out), errors.Join(errs...)
}

// links returns the site roles of each Discord role, by server, for the
// enabled servers. It leaves out a site role that a Discord role may not
// give.
func (r *Resolver) links(ctx context.Context) (map[string]map[string][]string, error) {
	guilds, err := r.Store.DiscordGuilds(ctx)
	if err != nil {
		return nil, err
	}

	all, err := r.Store.DiscordRoleLinks(ctx)
	if err != nil {
		return nil, err
	}

	on := map[string]bool{}
	for _, g := range guilds {
		on[g.ID] = g.Enabled
	}

	out := map[string]map[string][]string{}

	for _, l := range all {
		if !on[l.GuildID] || !slices.Contains(client.DiscordRoles, l.Role) {
			continue
		}

		if out[l.GuildID] == nil {
			out[l.GuildID] = map[string][]string{}
		}

		out[l.GuildID][l.DiscordRoleID] = append(out[l.GuildID][l.DiscordRoleID], l.Role)
	}

	return out, nil
}

// member returns the Discord role IDs of a user in a server, from the cache
// when it is fresh.
func (r *Resolver) member(ctx context.Context, guild, user string) ([]string, error) {
	k := memberKey{guild, user}
	now := r.now()

	r.mu.Lock()
	c, ok := r.members[k]
	r.mu.Unlock()

	if ok && now.Sub(c.at) < FreshFor {
		return c.roles, nil
	}

	roles, in, err := r.API.MemberRoles(ctx, guild, user)
	if err != nil {
		if ok && now.Sub(c.at) < StaleFor {
			return c.roles, nil
		}

		return nil, err
	}

	if !in {
		roles = nil
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if r.members == nil || len(r.members) >= maxCached {
		r.members = r.fresh(now)
	}

	r.members[k] = member{roles: roles, at: now}

	return roles, nil
}

// fresh returns the cached members that are younger than StaleFor. The
// caller holds the lock.
func (r *Resolver) fresh(now time.Time) map[memberKey]member {
	out := map[memberKey]member{}

	for k, m := range r.members {
		if now.Sub(m.at) < StaleFor {
			out[k] = m
		}
	}

	return out
}

func (r *Resolver) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}

	return time.Now()
}
