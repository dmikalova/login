package queryerrors

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dmikalova/login/internal/idtoken"
	"github.com/dmikalova/login/internal/store"
)

var t0 = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

type checker struct{ err error }

func (c checker) Check(context.Context, *http.Request) (string, error) {
	return "site@example.iam.gserviceaccount.com", c.err
}

func post(t *testing.T, c Checker, s *store.Memory, body string) int {
	t.Helper()

	h := Handler(
		c,
		s,
		func() time.Time { return t0 },
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
	rec := httptest.NewRecorder()
	h.ServeHTTP(
		rec,
		httptest.NewRequest(http.MethodPost, "/hooks/query-errors", strings.NewReader(body)),
	)

	return rec.Code
}

func TestHandlerStoresTheCounts(t *testing.T) {
	s := store.NewMemory()
	body := `{"site":"decks.keyforge.cards","errors":[
		{"message":"unknown field \"hosue\"","field":"hosue","count":3,"example":"hosue:dis"},
		{"message":"","count":2},
		{"message":"expected a term","count":0}]}`

	if code := post(t, checker{}, s, body); code != http.StatusNoContent {
		t.Fatalf("status %d", code)
	}

	rows, _ := s.QueryErrors(context.Background(), t0)
	if len(rows) != 1 || rows[0].Count != 3 || rows[0].Field != "hosue" ||
		rows[0].Site != "decks.keyforge.cards" || !rows[0].Day.Equal(store.Day(t0)) {
		t.Fatalf("only the error with a message and a count is stored: %+v", rows)
	}
}

func TestHandlerRefusesABadPost(t *testing.T) {
	cases := []struct {
		name string
		c    Checker
		body string
		want int
	}{
		{"no token", checker{err: idtoken.ErrNoToken}, `{"site":"a"}`, http.StatusUnauthorized},
		{"not allowed", checker{err: idtoken.ErrNotAllowed}, `{"site":"a"}`, http.StatusForbidden},
		{"no site", checker{}, `{"errors":[]}`, http.StatusBadRequest},
		{"not json", checker{}, `{`, http.StatusBadRequest},
		{"too many", checker{}, `{"site":"a","errors":[` +
			strings.Repeat(`{"message":"x","count":1},`, maxErrors) + `{"message":"x","count":1}]}`,
			http.StatusBadRequest},
	}

	for _, c := range cases {
		if code := post(t, c.c, store.NewMemory(), c.body); code != c.want {
			t.Errorf("%s: status %d, want %d", c.name, code, c.want)
		}
	}
}

func TestRowsCutTheLongTexts(t *testing.T) {
	rows, ok := Rows(Post{Site: "a", Errors: []Error{{
		Message: strings.Repeat("m", 1000), Count: maxCount * 2, Example: strings.Repeat("e", 1000),
	}}}, t0)
	if !ok || len(rows) != 1 {
		t.Fatalf("rows %v %v", rows, ok)
	}

	if r := rows[0]; len([]rune(r.Message)) != maxMessage || len([]rune(r.Example)) != maxExample ||
		r.Count != maxCount {
		t.Fatalf(
			"the long values are cut: %d %d %d",
			len([]rune(r.Message)),
			len([]rune(r.Example)),
			r.Count,
		)
	}
}

func TestTopAddsUpTheDays(t *testing.T) {
	day2 := t0.AddDate(0, 0, -1)
	rows := []store.QueryError{
		{Day: t0, Site: "d", Message: "a", Count: 1, Example: "new"},
		{Day: t0, Site: "d", Message: "b", Count: 4},
		{Day: day2, Site: "d", Message: "a", Count: 5, Example: "old"},
		{Day: day2, Site: "g", Message: "a", Count: 1},
	}

	top := Top(rows, 2)
	if len(top) != 2 || top[0].Message != "a" || top[0].Count != 6 || top[0].Example != "new" ||
		top[1].Message != "b" {
		t.Fatalf("top %+v", top)
	}
}
