package store

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"
)

// PersonalToken is a token that a user made for a program (ADR 0009). The
// store keeps only the hash of its text. A revoke deletes the row.
type PersonalToken struct {
	ID     string
	UserID string
	Name   string
	// Scope is a name of client.Scopes.
	Scope     string
	CreatedAt time.Time
	// LastUsedAt is the time of the last trade, or zero.
	LastUsedAt time.Time
	// ExpiresAt is zero for a token that never ends.
	ExpiresAt time.Time
}

// Ended reports whether the token is past its end.
func (t PersonalToken) Ended(now time.Time) bool {
	return !t.ExpiresAt.IsZero() && !now.Before(t.ExpiresAt)
}

// PersonalTokenRetention keeps an expired token on the account page, so the
// user sees why a program stopped.
const PersonalTokenRetention = 30 * 24 * time.Hour

// memToken is a PersonalToken with its hash.
type memToken struct {
	t    PersonalToken
	hash string
}

// CreatePersonalToken implements Store.
func (m *Memory) CreatePersonalToken(_ context.Context, t PersonalToken, hash []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.users[t.UserID]; !ok {
		return ErrNotFound
	}

	if slices.ContainsFunc(m.tokens, func(mt memToken) bool { return mt.t.ID == t.ID }) {
		return ErrConflict
	}

	m.tokens = append(m.tokens, memToken{t: t, hash: string(hash)})

	return nil
}

// PersonalTokens implements Store.
func (m *Memory) PersonalTokens(_ context.Context, userID string) ([]PersonalToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var out []PersonalToken

	for _, mt := range m.tokens {
		if mt.t.UserID == userID {
			out = append(out, mt.t)
		}
	}

	slices.SortFunc(out, func(a, b PersonalToken) int {
		return cmp.Or(b.CreatedAt.Compare(a.CreatedAt), strings.Compare(a.ID, b.ID))
	})

	return out, nil
}

// UsePersonalToken implements Store.
func (m *Memory) UsePersonalToken(
	_ context.Context,
	hash []byte,
	now time.Time,
) (PersonalToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	for i, mt := range m.tokens {
		if mt.hash == string(hash) && !mt.t.Ended(now) {
			m.tokens[i].t.LastUsedAt = now

			return m.tokens[i].t, nil
		}
	}

	return PersonalToken{}, ErrNotFound
}

// DeletePersonalToken implements Store.
func (m *Memory) DeletePersonalToken(
	_ context.Context,
	userID, id string,
) (PersonalToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	for i, mt := range m.tokens {
		if mt.t.ID == id && mt.t.UserID == userID {
			m.tokens = slices.Delete(m.tokens, i, i+1)

			return mt.t, nil
		}
	}

	return PersonalToken{}, ErrNotFound
}

// DeletePersonalTokens implements Store.
func (m *Memory) DeletePersonalTokens(_ context.Context, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.dropTokens(func(t PersonalToken) bool { return t.UserID == userID })

	return nil
}

// dropTokens deletes the tokens that match. The caller holds the lock.
func (m *Memory) dropTokens(match func(PersonalToken) bool) {
	m.tokens = slices.DeleteFunc(m.tokens, func(mt memToken) bool { return match(mt.t) })
}
