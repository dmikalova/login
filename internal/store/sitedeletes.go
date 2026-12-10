package store

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"
)

// SiteDelete is a delete of the data of a deleted account on one site that
// is not done yet (ADR 0004). The row stays until the site confirms the
// delete.
type SiteDelete struct {
	UserID string
	// Site is the name of the site, such as "decks".
	Site      string
	CreatedAt time.Time
	// Attempts is the number of failed tries.
	Attempts int
	// NextAt is the time of the next try.
	NextAt time.Time
	// LastError is the error of the last failed try. It names no user data.
	LastError string
}

// siteDeleteKey is the primary key of a site_deletes row.
type siteDeleteKey struct {
	userID, site string
}

// AddSiteDeletes implements Store.
func (m *Memory) AddSiteDeletes(
	_ context.Context,
	userID string,
	sites []string,
	now time.Time,
) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	for _, s := range sites {
		k := siteDeleteKey{userID, s}
		if _, ok := m.siteDeletes[k]; !ok {
			m.siteDeletes[k] = SiteDelete{UserID: userID, Site: s, CreatedAt: now, NextAt: now}
		}
	}

	return nil
}

// SiteDeletes implements Store.
func (m *Memory) SiteDeletes(_ context.Context, due time.Time, limit int) ([]SiteDelete, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var out []SiteDelete

	for _, d := range m.siteDeletes {
		if !d.NextAt.After(due) {
			out = append(out, d)
		}
	}

	slices.SortFunc(out, func(a, b SiteDelete) int {
		return cmp.Or(
			a.NextAt.Compare(b.NextAt),
			strings.Compare(a.UserID, b.UserID),
			strings.Compare(a.Site, b.Site),
		)
	})

	return out[:min(len(out), max(limit, 0))], nil
}

// FinishSiteDelete implements Store.
func (m *Memory) FinishSiteDelete(_ context.Context, userID, site string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	delete(m.siteDeletes, siteDeleteKey{userID, site})

	return nil
}

// FailSiteDelete implements Store.
func (m *Memory) FailSiteDelete(_ context.Context, d SiteDelete) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	k := siteDeleteKey{d.UserID, d.Site}

	row, ok := m.siteDeletes[k]
	if !ok {
		return ErrNotFound
	}

	row.Attempts, row.NextAt, row.LastError = d.Attempts, d.NextAt, d.LastError
	m.siteDeletes[k] = row

	return nil
}
