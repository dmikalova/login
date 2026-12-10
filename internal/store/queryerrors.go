package store

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"
)

// QueryError is the count of one search error of one site on one day.
type QueryError struct {
	Day time.Time
	// Site is the host of the site, such as decks.keyforge.cards.
	Site string
	// Message is the error text of the query parser.
	Message string
	// Field is the search field of the error, or "".
	Field string
	Count int
	// Example is the last query with the error.
	Example string
}

// qerrKey is the primary key of a query_errors row.
type qerrKey struct {
	day, site, message, field string
}

// AddQueryErrors implements Store.
func (m *Memory) AddQueryErrors(_ context.Context, errs []QueryError) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	for _, e := range errs {
		d := Day(e.Day)
		k := qerrKey{d.Format(time.DateOnly), e.Site, e.Message, e.Field}
		row := m.qerrs[k]
		row.Day, row.Site, row.Message, row.Field = d, e.Site, e.Message, e.Field
		row.Count += e.Count
		row.Example = e.Example
		m.qerrs[k] = row
	}

	return nil
}

// QueryErrors implements Store.
func (m *Memory) QueryErrors(_ context.Context, since time.Time) ([]QueryError, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var out []QueryError

	for _, row := range m.qerrs {
		if !row.Day.Before(Day(since)) {
			out = append(out, row)
		}
	}

	slices.SortFunc(out, func(a, b QueryError) int {
		return cmp.Or(
			b.Day.Compare(a.Day),
			strings.Compare(a.Site, b.Site),
			strings.Compare(a.Message, b.Message),
			strings.Compare(a.Field, b.Field),
		)
	})

	return out, nil
}

// cleanupQueryErrors deletes the rows after QueryErrorRetention. The caller
// holds the lock.
func (m *Memory) cleanupQueryErrors(now time.Time) {
	oldest := Day(now.Add(-QueryErrorRetention)).Format(time.DateOnly)
	for k := range m.qerrs {
		if k.day < oldest {
			delete(m.qerrs, k)
		}
	}
}
