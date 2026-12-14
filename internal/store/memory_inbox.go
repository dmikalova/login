package store

import (
	"cmp"
	"context"
	"slices"
	"time"
)

// AddInboxItem implements Store.
func (m *Memory) AddInboxItem(_ context.Context, it InboxItem) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.users[it.AccountID]; !ok {
		it.AccountID = ""
	}

	it.ID = int64(len(m.inbox)) + 1
	if n := len(m.inbox); n > 0 {
		it.ID = m.inbox[n-1].ID + 1
	}

	it.Fields = slices.Clone(it.Fields)
	if it.Fields == nil {
		it.Fields = []InboxField{}
	}

	it.ResolvedAt, it.ResolvedBy = time.Time{}, ""
	m.inbox = append(m.inbox, it)

	return it.ID, nil
}

// InboxItem implements Store.
func (m *Memory) InboxItem(_ context.Context, id int64) (InboxItem, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	i := m.inboxIndex(id)
	if i < 0 {
		return InboxItem{}, ErrNotFound
	}

	return m.inbox[i], nil
}

// InboxItems implements Store.
func (m *Memory) InboxItems(_ context.Context, f InboxFilter, limit int) ([]InboxItem, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	out := []InboxItem{}
	now := time.Now()

	for _, it := range m.inbox {
		if inboxFilterKeeps(f, it, now) {
			out = append(out, it)
		}
	}

	sortInbox(out)

	return out[:min(limit, len(out))], nil
}

// InboxItemsFor implements Store.
func (m *Memory) InboxItemsFor(_ context.Context, accountID string) ([]InboxItem, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var out []InboxItem

	for _, it := range m.inbox {
		if accountID != "" && it.AccountID == accountID {
			out = append(out, it)
		}
	}

	slices.SortFunc(out, func(a, b InboxItem) int {
		return cmp.Or(b.CreatedAt.Compare(a.CreatedAt), cmp.Compare(b.ID, a.ID))
	})

	return out, nil
}

// OpenInboxCount implements Store.
func (m *Memory) OpenInboxCount(_ context.Context) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	n := 0
	now := time.Now()

	for _, it := range m.inbox {
		if inboxFilterKeeps(InboxOpen, it, now) {
			n++
		}
	}

	return n, nil
}

// ResolveInboxItem implements Store.
func (m *Memory) ResolveInboxItem(_ context.Context, id int64, by string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	i := m.inboxIndex(id)
	if i < 0 {
		return ErrNotFound
	}

	if at.IsZero() {
		by = ""
	}

	m.inbox[i].ResolvedAt, m.inbox[i].ResolvedBy = at, by

	return nil
}

// SnoozeInboxItem implements Store.
func (m *Memory) SnoozeInboxItem(_ context.Context, id int64, until time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	i := m.inboxIndex(id)
	if i < 0 {
		return ErrNotFound
	}

	m.inbox[i].SnoozedUntil = until

	return nil
}

// inboxFilterKeeps reports whether a filter keeps an item at now.
func inboxFilterKeeps(f InboxFilter, it InboxItem, now time.Time) bool {
	switch f {
	case InboxOpen:
		return !it.Resolved() && !it.Snoozed(now)
	case InboxSnoozed:
		return it.Snoozed(now)
	case InboxDone:
		return it.Resolved()
	case InboxAll:
	}

	return true
}

func (m *Memory) inboxIndex(id int64) int {
	return slices.IndexFunc(m.inbox, func(it InboxItem) bool { return it.ID == id })
}

// sortInbox puts the open items first, then the newest first.
func sortInbox(items []InboxItem) {
	slices.SortFunc(items, func(a, b InboxItem) int {
		ra, rb := 0, 0
		if a.Resolved() {
			ra = 1
		}

		if b.Resolved() {
			rb = 1
		}

		return cmp.Or(
			cmp.Compare(ra, rb),
			b.CreatedAt.Compare(a.CreatedAt),
			cmp.Compare(b.ID, a.ID),
		)
	})
}
