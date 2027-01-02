package store

import (
	"cmp"
	"context"
	"maps"
	"math"
	"slices"
	"strings"
	"sync"
	"time"
)

// Memory is a Store in memory with the rules of Postgres. Tests use it.
type Memory struct {
	mu          sync.Mutex
	users       map[string]User
	identities  map[string]Identity
	sessions    map[string]Session
	refresh     map[string]memRefresh
	email       map[string]memEmail
	challenges  map[string]time.Time
	keys        []SigningKey
	audit       []AuditEntry
	counts      map[string]DailyCount
	salts       map[string][]byte
	views       map[viewKey]PageView
	qerrs       map[qerrKey]QueryError
	siteDeletes map[siteDeleteKey]SiteDelete
	inbox       []InboxItem
	guilds      map[string]DiscordGuild
	links       []DiscordRoleLink
	tokens      []memToken
}

// viewKey is the primary key of a page_views row.
type viewKey struct {
	day     string
	visitor string
	site    string
	path    string
}

type memRefresh struct {
	session string
	used    time.Time
}

type memEmail struct {
	t    EmailToken
	used bool
}

// NewMemory returns an empty Memory.
func NewMemory() *Memory {
	return &Memory{
		users:       map[string]User{},
		identities:  map[string]Identity{},
		sessions:    map[string]Session{},
		refresh:     map[string]memRefresh{},
		email:       map[string]memEmail{},
		challenges:  map[string]time.Time{},
		counts:      map[string]DailyCount{},
		salts:       map[string][]byte{},
		views:       map[viewKey]PageView{},
		qerrs:       map[qerrKey]QueryError{},
		siteDeletes: map[siteDeleteKey]SiteDelete{},
		guilds:      map[string]DiscordGuild{},
	}
}

var _ Store = (*Memory)(nil)

// IdentityBySubject implements Store.
func (m *Memory) IdentityBySubject(_ context.Context, provider, subject string) (Identity, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	for _, id := range m.identities {
		if id.Provider == provider && id.Subject == subject {
			return id, nil
		}
	}

	return Identity{}, ErrNotFound
}

// UsersWithVerifiedEmail implements Store.
func (m *Memory) UsersWithVerifiedEmail(_ context.Context, email string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var out []string

	for _, id := range m.identities {
		if id.EmailVerified && id.Email == email && !slices.Contains(out, id.UserID) {
			out = append(out, id.UserID)
		}
	}

	slices.Sort(out)

	return out, nil
}

// CreateUser implements Store.
func (m *Memory) CreateUser(_ context.Context, u User, first Identity) (User, Identity, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.hasSubject(first.Provider, first.Subject) {
		return User{}, Identity{}, ErrConflict
	}

	// A set ID is kept, so the local dev run has fixed people.
	if u.ID == "" {
		u.ID = NewID()
	}

	m.users[u.ID] = u
	first.ID, first.UserID = NewID(), u.ID
	m.identities[first.ID] = first

	return u, first, nil
}

func (m *Memory) hasSubject(provider, subject string) bool {
	for _, id := range m.identities {
		if id.Provider == provider && id.Subject == subject {
			return true
		}
	}

	return false
}

// AddIdentity implements Store.
func (m *Memory) AddIdentity(_ context.Context, id Identity) (Identity, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.users[id.UserID]; !ok {
		return Identity{}, ErrNotFound
	}

	if m.hasSubject(id.Provider, id.Subject) {
		return Identity{}, ErrConflict
	}

	id.ID = NewID()
	m.identities[id.ID] = id

	return id, nil
}

// TouchIdentity implements Store.
func (m *Memory) TouchIdentity(_ context.Context, id Identity) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	cur, ok := m.identities[id.ID]
	if !ok {
		return ErrNotFound
	}

	cur.Email, cur.EmailVerified, cur.Name, cur.LastUsedAt = id.Email, id.EmailVerified, id.Name, id.LastUsedAt
	m.identities[id.ID] = cur

	return nil
}

// User implements Store.
func (m *Memory) User(_ context.Context, id string) (User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	u, ok := m.users[id]
	if !ok {
		return User{}, ErrNotFound
	}

	return u, nil
}

// UpdateUser implements Store.
func (m *Memory) UpdateUser(_ context.Context, u User) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.users[u.ID]; !ok {
		return ErrNotFound
	}

	for id, o := range m.users {
		if id != u.ID && u.Username != "" && strings.EqualFold(o.Username, u.Username) {
			return ErrUsernameTaken
		}
	}

	u.Roles = m.users[u.ID].Roles
	u.Settings = m.users[u.ID].Settings
	m.users[u.ID] = u

	return nil
}

// SetRoles implements Store.
func (m *Memory) SetRoles(_ context.Context, userID string, roles []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	u, ok := m.users[userID]
	if !ok {
		return ErrNotFound
	}

	u.Roles = sortedRoles(roles)
	m.users[userID] = u

	return nil
}

// SetSetting implements Store.
func (m *Memory) SetSetting(_ context.Context, userID, key, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	u, ok := m.users[userID]
	if !ok {
		return ErrNotFound
	}

	settings := maps.Clone(u.Settings)
	if settings == nil {
		settings = map[string]string{}
	}

	if value == "" {
		delete(settings, key)
	} else {
		settings[key] = value
	}

	u.Settings = settings
	m.users[userID] = u

	return nil
}

// Identities implements Store.
func (m *Memory) Identities(_ context.Context, userID string) ([]Identity, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var out []Identity

	for _, id := range m.identities {
		if id.UserID == userID {
			out = append(out, id)
		}
	}

	slices.SortFunc(out, func(a, b Identity) int { return a.CreatedAt.Compare(b.CreatedAt) })

	return out, nil
}

// DeleteIdentity implements Store.
func (m *Memory) DeleteIdentity(_ context.Context, userID, identityID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	id, ok := m.identities[identityID]
	if !ok || id.UserID != userID {
		return ErrNotFound
	}

	n := 0

	for _, other := range m.identities {
		if other.UserID == userID {
			n++
		}
	}

	if n <= 1 {
		return ErrLastIdentity
	}

	delete(m.identities, identityID)

	return nil
}

// DeleteUser implements Store.
func (m *Memory) DeleteUser(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.users[id]; !ok {
		return ErrNotFound
	}

	var emails []string

	for k, ident := range m.identities {
		if ident.UserID == id {
			emails = append(emails, ident.Email)
			delete(m.identities, k)
		}
	}

	for k, s := range m.sessions {
		if s.UserID == id {
			delete(m.sessions, k)

			for h, r := range m.refresh {
				if r.session == k {
					delete(m.refresh, h)
				}
			}
		}
	}

	for k, e := range m.email {
		if e.t.LinkUserID == id || slices.Contains(emails, e.t.Email) {
			delete(m.email, k)
		}
	}

	for i, it := range m.inbox {
		if it.AccountID == id {
			m.inbox[i].AccountID = ""
		}
	}

	m.dropTokens(func(t PersonalToken) bool { return t.UserID == id })
	delete(m.users, id)

	return nil
}

// FindUsers implements Store.
func (m *Memory) FindUsers(_ context.Context, query string) ([]User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	q := strings.ToLower(strings.TrimSpace(query))

	var out []User

	for _, u := range m.users {
		match := u.ID == q || (u.Username != "" && strings.EqualFold(u.Username, q))

		for _, id := range m.identities {
			if id.UserID == u.ID && id.Email != "" && id.Email == q {
				match = true
			}
		}

		if match {
			out = append(out, u)
		}
	}

	return out, nil
}

// UsersWithRole implements Store.
func (m *Memory) UsersWithRole(_ context.Context, role string) ([]User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var out []User

	for _, u := range m.users {
		if slices.Contains(u.Roles, role) {
			out = append(out, u)
		}
	}

	slices.SortFunc(out, func(a, b User) int {
		if c := strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); c != 0 {
			return c
		}

		return strings.Compare(a.ID, b.ID)
	})

	return out, nil
}

// UserCount implements Store.
func (m *Memory) UserCount(context.Context) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	return len(m.users), nil
}

// CreateSession implements Store.
func (m *Memory) CreateSession(_ context.Context, s Session, refreshHash []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.users[s.UserID]; !ok {
		return ErrNotFound
	}

	m.sessions[s.ID] = s
	m.refresh[string(refreshHash)] = memRefresh{session: s.ID}

	return nil
}

// Session implements Store.
func (m *Memory) Session(_ context.Context, id string) (Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	s, ok := m.sessions[id]
	if !ok {
		return Session{}, ErrNotFound
	}

	return s, nil
}

// Sessions implements Store.
func (m *Memory) Sessions(_ context.Context, userID string) ([]Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var out []Session

	for _, s := range m.sessions {
		if s.UserID == userID {
			out = append(out, s)
		}
	}

	slices.SortFunc(out, func(a, b Session) int { return a.CreatedAt.Compare(b.CreatedAt) })

	return out, nil
}

// RotateRefresh implements Store.
func (m *Memory) RotateRefresh(
	_ context.Context,
	oldHash, newHash []byte,
	now time.Time,
	grace, lifetime time.Duration,
) (Session, Rotation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	r, ok := m.refresh[string(oldHash)]
	if !ok {
		return Session{}, 0, ErrNotFound
	}

	s, ok := m.sessions[r.session]
	if !ok || !s.Active(now) {
		return Session{}, 0, ErrNotFound
	}

	if !r.used.IsZero() {
		if now.Sub(r.used) <= grace {
			m.refresh[string(newHash)] = memRefresh{session: s.ID}

			return s, Raced, nil
		}

		s.RevokedAt = now
		m.sessions[s.ID] = s

		return Session{}, 0, ErrReused
	}

	r.used = now
	m.refresh[string(oldHash)] = r
	m.refresh[string(newHash)] = memRefresh{session: s.ID}
	s.LastUsedAt, s.ExpiresAt = now, now.Add(lifetime)
	m.sessions[s.ID] = s

	return s, Rotated, nil
}

// UseLongToken implements Store.
func (m *Memory) UseLongToken(
	_ context.Context,
	hash []byte,
	provider string,
	now time.Time,
	lifetime time.Duration,
) (Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	r, ok := m.refresh[string(hash)]
	if !ok || !r.used.IsZero() {
		return Session{}, ErrNotFound
	}

	s, ok := m.sessions[r.session]
	if !ok || !s.Active(now) || s.Provider != provider {
		return Session{}, ErrNotFound
	}

	s.LastUsedAt, s.ExpiresAt = now, now.Add(lifetime)
	m.sessions[s.ID] = s

	return s, nil
}

// RevokeSession implements Store.
func (m *Memory) RevokeSession(_ context.Context, id string, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if s, ok := m.sessions[id]; ok && s.RevokedAt.IsZero() {
		s.RevokedAt = now
		m.sessions[id] = s
	}

	return nil
}

// RevokeUserSessions implements Store.
func (m *Memory) RevokeUserSessions(_ context.Context, userID string, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	for id, s := range m.sessions {
		if s.UserID == userID && s.RevokedAt.IsZero() {
			s.RevokedAt = now
			m.sessions[id] = s
		}
	}

	return nil
}

// CreateEmailToken implements Store.
func (m *Memory) CreateEmailToken(_ context.Context, t EmailToken) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.email[string(t.Hash)] = memEmail{t: t}

	return nil
}

// CountEmailTokens implements Store.
func (m *Memory) CountEmailTokens(_ context.Context, email string, since time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	n := 0

	for _, e := range m.email {
		if e.t.Email == email && !e.t.CreatedAt.Before(since) {
			n++
		}
	}

	return n, nil
}

// ConsumeEmailToken implements Store.
func (m *Memory) ConsumeEmailToken(
	_ context.Context,
	hash []byte,
	now time.Time,
) (EmailToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	e, ok := m.email[string(hash)]
	if !ok || e.used || !now.Before(e.t.ExpiresAt) {
		return EmailToken{}, ErrNotFound
	}

	e.used = true
	m.email[string(hash)] = e

	return e.t, nil
}

// SpendChallenge implements Store.
func (m *Memory) SpendChallenge(_ context.Context, hash []byte, expires time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.challenges[string(hash)]; ok {
		return false, nil
	}

	m.challenges[string(hash)] = expires

	return true, nil
}

// SigningKeys implements Store.
func (m *Memory) SigningKeys(context.Context) ([]SigningKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	out := slices.Clone(m.keys)
	slices.SortFunc(out, func(a, b SigningKey) int { return b.CreatedAt.Compare(a.CreatedAt) })

	return out, nil
}

// AddSigningKey implements Store.
func (m *Memory) AddSigningKey(_ context.Context, k SigningKey) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.keys = append(m.keys, k)

	return nil
}

// DeleteSigningKeysBefore implements Store.
func (m *Memory) DeleteSigningKeysBefore(_ context.Context, t time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.keys = slices.DeleteFunc(m.keys, func(k SigningKey) bool { return k.CreatedAt.Before(t) })

	return nil
}

// Audit implements Store.
func (m *Memory) Audit(_ context.Context, e AuditEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	e.ID = int64(len(m.audit) + 1)
	e.Detail = maps.Clone(e.Detail)
	m.audit = append(m.audit, e)

	return nil
}

// AuditFor implements Store.
func (m *Memory) AuditFor(_ context.Context, userID string) ([]AuditEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var out []AuditEntry

	for _, e := range m.audit {
		if e.TargetID == userID || e.ActorID == userID {
			out = append(out, e)
		}
	}

	return out, nil
}

// RecentAudit implements Store.
func (m *Memory) RecentAudit(_ context.Context, limit int) ([]AuditEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	out := slices.Clone(m.audit)
	slices.Reverse(out)

	if len(out) > limit {
		out = out[:limit]
	}

	return out, nil
}

// DomainAudit implements Store.
func (m *Memory) DomainAudit(
	ctx context.Context,
	domain string,
	limit int,
) ([]AuditEntry, error) {
	all, err := m.RecentAudit(ctx, math.MaxInt)
	out := slices.DeleteFunc(
		all,
		func(e AuditEntry) bool { return e.Detail[AuditDomain] != domain },
	)

	return out[:min(len(out), limit)], err
}

// CountEvent implements Store.
func (m *Memory) CountEvent(_ context.Context, day time.Time, provider, kind string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	k := day.Format(time.DateOnly) + "/" + provider + "/" + kind
	c := m.counts[k]
	c.Day, c.Provider, c.Kind = Day(day), provider, kind
	c.Count++
	m.counts[k] = c

	return nil
}

// DailyCounts implements Store.
func (m *Memory) DailyCounts(_ context.Context, since time.Time) ([]DailyCount, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var out []DailyCount

	for _, c := range m.counts {
		if !c.Day.Before(Day(since)) {
			out = append(out, c)
		}
	}

	slices.SortFunc(out, func(a, b DailyCount) int {
		if c := b.Day.Compare(a.Day); c != 0 {
			return c
		}

		return strings.Compare(a.Provider+a.Kind, b.Provider+b.Kind)
	})

	return out, nil
}

// Cleanup implements Store.
func (m *Memory) Cleanup(_ context.Context, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	for k, e := range m.email {
		if e.t.ExpiresAt.Add(EmailTokenRetention).Before(now) {
			delete(m.email, k)
		}
	}

	for k, exp := range m.challenges {
		if exp.Before(now) {
			delete(m.challenges, k)
		}
	}

	for id, s := range m.sessions {
		ended := s.ExpiresAt
		if !s.RevokedAt.IsZero() {
			ended = s.RevokedAt
		}

		if ended.Add(SessionRetention).Before(now) {
			delete(m.sessions, id)

			for h, r := range m.refresh {
				if r.session == id {
					delete(m.refresh, h)
				}
			}
		}
	}

	m.dropTokens(func(t PersonalToken) bool {
		return t.Ended(now.Add(-PersonalTokenRetention))
	})

	today := Day(now).Format(time.DateOnly)
	for day := range m.salts {
		if day < today {
			delete(m.salts, day)
		}
	}

	oldest := Day(now.Add(-PageViewRetention)).Format(time.DateOnly)
	for k := range m.views {
		if k.day < oldest {
			delete(m.views, k)
		}
	}

	m.cleanupQueryErrors(now)

	m.inbox = slices.DeleteFunc(m.inbox, func(it InboxItem) bool {
		return it.Resolved() && it.ResolvedAt.Before(now.Add(-InboxRetention))
	})

	return nil
}

// VisitSalt implements Store.
func (m *Memory) VisitSalt(_ context.Context, day time.Time, fresh []byte) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	d := Day(day).Format(time.DateOnly)
	if s, ok := m.salts[d]; ok {
		return slices.Clone(s), nil
	}

	m.salts[d] = slices.Clone(fresh)

	return slices.Clone(fresh), nil
}

// RecordView implements Store.
func (m *Memory) RecordView(_ context.Context, v PageView, fold []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	d := Day(v.Day)
	ds := d.Format(time.DateOnly)

	if fold != nil && string(fold) != string(v.Visitor) {
		for k, row := range m.views {
			if k.day != ds || k.visitor != string(fold) {
				continue
			}

			delete(m.views, k)

			k.visitor = string(v.Visitor)
			to, ok := m.views[k]
			if !ok {
				to.NotFound = row.NotFound
			}

			to.Day, to.Visitor, to.Site, to.Path = d, slices.Clone(v.Visitor), k.site, k.path
			to.Views += row.Views
			to.SignedIn = true
			m.views[k] = to
		}
	}

	k := viewKey{day: ds, visitor: string(v.Visitor), site: v.Site, path: v.Path}
	row := m.views[k]
	row.Day, row.Visitor, row.Site, row.Path = d, slices.Clone(v.Visitor), v.Site, v.Path
	row.Views++
	row.SignedIn = row.SignedIn || v.SignedIn
	row.NotFound = v.NotFound
	m.views[k] = row

	return nil
}

// PageViews implements Store.
func (m *Memory) PageViews(_ context.Context, since time.Time) ([]PageView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var out []PageView

	for _, row := range m.views {
		if !row.Day.Before(Day(since)) {
			row.Visitor = slices.Clone(row.Visitor)
			out = append(out, row)
		}
	}

	slices.SortFunc(out, func(a, b PageView) int {
		if c := b.Day.Compare(a.Day); c != 0 {
			return c
		}

		return strings.Compare(
			a.Site+" "+a.Path+" "+string(a.Visitor),
			b.Site+" "+b.Path+" "+string(b.Visitor),
		)
	})

	return out, nil
}

// UsersToRename implements Store.
func (m *Memory) UsersToRename(_ context.Context) ([]User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var out []User

	for _, u := range m.users {
		if u.Username == "" {
			out = append(out, u)
		}
	}

	slices.SortFunc(out, func(a, b User) int {
		return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), strings.Compare(a.ID, b.ID))
	})

	return out, nil
}
