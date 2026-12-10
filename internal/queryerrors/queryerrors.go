// Package queryerrors takes the search errors that the sites post to
// /hooks/query-errors and stores a count for each error on each day. The
// admin traffic page shows the most common errors, so the search language
// and its help can follow what people type.
package queryerrors

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dmikalova/login/internal/idtoken"
	"github.com/dmikalova/login/internal/store"
)

// The limits of a post. A site posts the errors of a few minutes at a time.
const (
	maxBody    = 64 << 10
	maxErrors  = 200
	maxSite    = 100
	maxMessage = 300
	maxField   = 100
	maxExample = 300
	maxCount   = 100000
)

// Post is the body of POST /hooks/query-errors: the counts of the search
// errors of one site since its last post.
type Post struct {
	// Site is the host of the site, such as "decks.keyforge.cards".
	Site   string  `json:"site"`
	Errors []Error `json:"errors"`
}

// Error is the count of one search error.
type Error struct {
	// Message is the error text of the query parser.
	Message string `json:"message"`
	// Field is the search field of the error, or "".
	Field string `json:"field,omitempty"`
	Count int    `json:"count"`
	// Example is a query with the error.
	Example string `json:"example,omitempty"`
}

// Checker returns the service account of a hook request.
type Checker interface {
	Check(ctx context.Context, r *http.Request) (string, error)
}

// Adder stores the counts.
type Adder interface {
	AddQueryErrors(ctx context.Context, errs []store.QueryError) error
}

// Handler returns the handler of POST /hooks/query-errors. It takes a post
// only with a Google ID token of an allowed service account (package
// idtoken), and it answers 204.
func Handler(c Checker, a Adder, now func() time.Time, log *slog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sender, err := c.Check(r.Context(), r)

		switch {
		case errors.Is(err, idtoken.ErrNotAllowed):
			log.Warn("query errors from an account that is not allowed", "account", sender)
			http.Error(w, "not allowed", http.StatusForbidden)

			return
		case err != nil:
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "a Google ID token is required", http.StatusUnauthorized)

			return
		}

		var p Post
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&p); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)

			return
		}

		rows, ok := Rows(p, now())
		if !ok {
			http.Error(w, "bad request", http.StatusBadRequest)

			return
		}

		if err := a.AddQueryErrors(r.Context(), rows); err != nil {
			log.Error("query errors not stored", "err", err, "site", p.Site)
			http.Error(w, "the store failed", http.StatusInternalServerError)

			return
		}

		w.WriteHeader(http.StatusNoContent)
	})
}

// Rows checks a post and returns its rows for the day of now. It cuts the
// long texts and skips an error without a message or a count. It reports
// false for a post without a site, with too many errors, or with text that
// is not UTF-8.
func Rows(p Post, now time.Time) ([]store.QueryError, bool) {
	site := strings.TrimSpace(p.Site)
	if site == "" || len(p.Errors) > maxErrors || !utf8.ValidString(site) {
		return nil, false
	}

	rows := make([]store.QueryError, 0, len(p.Errors))

	for _, e := range p.Errors {
		if !utf8.ValidString(e.Message + e.Field + e.Example) {
			return nil, false
		}

		msg := strings.TrimSpace(e.Message)
		if msg == "" || e.Count < 1 {
			continue
		}

		rows = append(rows, store.QueryError{
			Day:     store.Day(now),
			Site:    clip(site, maxSite),
			Message: clip(msg, maxMessage),
			Field:   clip(strings.TrimSpace(e.Field), maxField),
			Count:   min(e.Count, maxCount),
			Example: clip(e.Example, maxExample),
		})
	}

	return rows, true
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}

	return string(r[:n-1]) + "…"
}

// Total is the count of one error over the days of a report.
type Total struct {
	Site, Message, Field string
	Count                int
	// Example is the example of the newest day.
	Example string
}

// Top adds up the rows of each error over the days and returns the n
// errors with the most counts. The rows come newest day first, as
// store.Store.QueryErrors returns them.
func Top(rows []store.QueryError, n int) []Total {
	idx := map[[3]string]int{}

	var out []Total

	for _, r := range rows {
		k := [3]string{r.Site, r.Message, r.Field}

		i, ok := idx[k]
		if !ok {
			i = len(out)
			idx[k] = i
			out = append(
				out,
				Total{Site: r.Site, Message: r.Message, Field: r.Field, Example: r.Example},
			)
		}

		out[i].Count += r.Count
	}

	slices.SortStableFunc(out, func(a, b Total) int { return b.Count - a.Count })

	return out[:min(n, len(out))]
}
