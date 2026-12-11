package server

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dmikalova/login/internal/store"
)

const firefox = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:161.0) Gecko/20100101 Firefox/161.0"

// view posts a page view the way views.js does: text/plain, with the
// cookies of the browser.
func (b *browser) view(origin, ip, ua, body string) *httptest.ResponseRecorder {
	b.t.Helper()

	r := httptest.NewRequest(http.MethodPost, base+"/api/view", strings.NewReader(body))
	r.Header.Set("Content-Type", "text/plain;charset=UTF-8")
	r.Header.Set("Origin", origin)
	r.Header.Set("Sec-Fetch-Site", "same-site")
	r.Header.Set("User-Agent", ua)
	r.RemoteAddr = ip + ":1234"

	for k, v := range b.cookies {
		r.AddCookie(&http.Cookie{Name: k, Value: v})
	}

	w := httptest.NewRecorder()
	b.h.h.ServeHTTP(w, r)

	return w
}

func TestViews(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	chains := "https://chains.keyforge.cards"
	b := h.browser(t)

	for _, tc := range []struct {
		name, origin, ua, body string
		want                   int
	}{
		{"page", chains, firefox, `{"path":"/"}`, http.StatusNoContent},
		{"query dropped", chains, firefox, `{"path":"/d/2026-12-03?x=1"}`, http.StatusNoContent},
		{"bot not counted", chains, "Mozilla/5.0 (compatible; Discordbot/2.0)", `{"path":"/x"}`, http.StatusNoContent},
		{"unknown site", "https://evil.example", firefox, `{"path":"/"}`, http.StatusForbidden},
		{"login host", base, firefox, `{"path":"/"}`, http.StatusForbidden},
		{"not a path", chains, firefox, `{"path":"https://evil.example/"}`, http.StatusBadRequest},
		{"not JSON", chains, firefox, `path=/`, http.StatusBadRequest},
	} {
		if w := b.view(tc.origin, "203.0.113.1", tc.ua, tc.body); w.Code != tc.want {
			t.Fatalf("%s: %d %s", tc.name, w.Code, w.Body.String())
		}
	}

	rows, _ := h.store.PageViews(ctx, t0)
	if len(rows) != 2 {
		t.Fatalf("rows %+v", rows)
	}

	for _, r := range rows {
		if r.Site != "chains.keyforge.cards" || r.SignedIn ||
			bytes.Contains(r.Visitor, []byte("203.0.113.1")) {
			t.Fatalf("row %+v", r)
		}
	}

	if rows[0].Path != "/d/2026-12-03" && rows[1].Path != "/d/2026-12-03" {
		t.Fatalf("paths %+v", rows)
	}

	// The same browser signs in. Its views of the day move to the account,
	// so it still counts as one visitor.
	b.signIn("https://chains.keyforge.cards/")

	if w := b.view(chains, "203.0.113.1", firefox, `{"path":"/"}`); w.Code != http.StatusNoContent {
		t.Fatalf("signed-in view: %d", w.Code)
	}

	rows, _ = h.store.PageViews(ctx, t0)
	if len(rows) != 2 {
		t.Fatalf("rows after sign-in %+v", rows)
	}

	for _, r := range rows {
		if !r.SignedIn || !bytes.Equal(r.Visitor, rows[0].Visitor) {
			t.Fatalf("not folded: %+v", rows)
		}

		if r.Path == "/" && r.Views != 2 {
			t.Fatalf("views of /: %d", r.Views)
		}
	}

	// After the access token expires, the view still counts for the account.
	*h.now = t0.Add(time.Hour)

	if w := b.view(
		chains,
		"198.51.100.7",
		firefox,
		`{"path":"/"}`,
	); w.Code != http.StatusNoContent {
		t.Fatalf("expired-token view: %d", w.Code)
	}

	if rows, _ = h.store.PageViews(ctx, t0); len(rows) != 2 {
		t.Fatalf("an expired token must keep the account key: %+v", rows)
	}
}

func TestViewsSkipAdmins(t *testing.T) {
	h := newHarness(t)
	b := h.browser(t)
	b.signIn("https://keyforge.cards/")

	c, _ := h.srv.verifier.Verify(context.Background(), b.cookies["kf_session"])
	h.srv.svc.Config.Admins = []string{c.Subject}

	if w := b.view(
		"https://chains.keyforge.cards",
		"203.0.113.1",
		firefox,
		`{"path":"/"}`,
	); w.Code != http.StatusNoContent {
		t.Fatalf("admin view: %d", w.Code)
	}

	if rows, _ := h.store.PageViews(context.Background(), t0); len(rows) != 0 {
		t.Fatalf("an admin view counted: %+v", rows)
	}

	// The Traffic page shows the views of others.
	other := h.browser(t)
	other.view("https://chains.keyforge.cards", "203.0.113.9", firefox, `{"path":"/"}`)

	b.signIn("https://keyforge.cards/")

	// The Traffic page shows the search errors that the sites posted.
	if err := h.store.AddQueryErrors(context.Background(), []store.QueryError{{
		Day: t0, Site: "decks.keyforge.cards", Message: "unknown field hosue", Count: 4,
		Example: "hosue:dis",
	}}); err != nil {
		t.Fatal(err)
	}

	w := adminRequest(b, "/traffic", http.MethodGet, nil)
	if w.Code != http.StatusOK ||
		!bytes.Contains(w.Body.Bytes(), []byte("chains.keyforge.cards/")) {
		t.Fatalf("traffic: %d %s", w.Code, w.Body.String())
	}

	if !bytes.Contains(w.Body.Bytes(), []byte("unknown field hosue")) ||
		!bytes.Contains(w.Body.Bytes(), []byte("hosue:dis")) {
		t.Fatalf("traffic has no search errors: %s", w.Body.String())
	}
}

// TestViewNotFound checks that the first view of a 404 page keeps its mark.
func TestViewNotFound(t *testing.T) {
	h := newHarness(t)
	b := h.browser(t)

	if w := b.view("https://chains.keyforge.cards", "203.0.113.1", firefox,
		`{"path":"/nope","notFound":true}`); w.Code != http.StatusNoContent {
		t.Fatalf("view: %d %s", w.Code, w.Body.String())
	}

	rows, _ := h.store.PageViews(context.Background(), t0)
	if len(rows) != 1 || !rows[0].NotFound || rows[0].Path != "/nope" {
		t.Fatalf("rows %+v", rows)
	}
}
