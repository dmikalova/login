package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dmikalova/login/client"
	"github.com/dmikalova/login/internal/sitedata"
	"github.com/dmikalova/login/internal/store"
)

// fakeSite is a site that keeps account data. It checks the ID token and
// records each call.
type fakeSite struct {
	srv *httptest.Server

	mu     sync.Mutex
	calls  []string
	status int
}

func newFakeSite(t *testing.T) *fakeSite {
	t.Helper()

	f := &fakeSite{status: http.StatusOK}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.calls = append(f.calls, r.Method+" "+r.URL.Path)
		status := f.status
		f.mu.Unlock()

		if r.Header.Get("Authorization") != "Bearer token-for-"+f.srv.URL {
			w.WriteHeader(http.StatusUnauthorized)

			return
		}

		switch {
		case status != http.StatusOK:
			w.WriteHeader(status)
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(
				w,
				`{"site":"decks.keyforge.cards","account":{"name":"Ada","share":true},`+
					`"marks":[{"deck_id":"d1","source":"site"}],"notes":[],"tags":[]}`,
			)
		}
	}))
	t.Cleanup(f.srv.Close)

	return f
}

func (f *fakeSite) set(status int) {
	f.mu.Lock()
	f.status = status
	f.mu.Unlock()
}

func (f *fakeSite) log() []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]string(nil), f.calls...)
}

// withSite turns the site data on in the harness, with the fake site.
func (h *harness) withSite(f *fakeSite) *sitedata.Deletes {
	d := &sitedata.Deletes{
		Client: &sitedata.Client{
			Sites: []sitedata.Site{{Name: "decks", Origin: f.srv.URL}},
			Token: func(_ context.Context, audience string) (string, error) {
				return "token-for-" + audience, nil
			},
			HTTP: f.srv.Client(),
		},
		Queue: h.store,
		Now:   func() time.Time { return *h.now },
	}
	h.srv.o.SiteData = d

	return d
}

// subject returns the user ID of the signed-in browser.
func (b *browser) subject() string {
	b.t.Helper()

	c, err := b.h.srv.verifier.Verify(context.Background(), b.cookies[client.CookieName])
	if err != nil {
		b.t.Fatal(err)
	}

	return c.Subject
}

func TestSiteDataExport(t *testing.T) {
	h := newHarness(t)
	site := newFakeSite(t)
	h.withSite(site)

	b := h.browser(t)
	b.signIn("https://keyforge.cards/")
	id := b.subject()

	export := func() fullExportJSON {
		t.Helper()

		w := b.get(base + "/account/export")
		if w.Code != http.StatusOK {
			t.Fatalf("export: %d %s", w.Code, w.Body)
		}

		var ex fullExportJSON
		if err := json.Unmarshal(w.Body.Bytes(), &ex); err != nil {
			t.Fatal(err)
		}

		return ex
	}

	ex := export()
	if ex.User.ID != id || len(ex.Sites) != 1 {
		t.Fatalf("export = %+v", ex)
	}

	s := ex.Sites[0]
	if s.Site != "decks" || s.Status != sitedata.StatusOK ||
		!strings.Contains(string(s.Data), `"deck_id": "d1"`) {
		t.Fatalf("decks section = %+v %s", s, s.Data)
	}

	if calls := site.log(); len(calls) != 1 || calls[0] != "GET /internal/users/"+id+"/export" {
		t.Fatalf("site calls = %v", calls)
	}

	site.set(http.StatusBadGateway)

	ex = export()
	if s := ex.Sites[0]; s.Status != sitedata.StatusUnavailable || s.Data != nil ||
		!strings.Contains(s.Note, "again later") || ex.User.ID != id {
		t.Fatalf("a site that fails: %+v", ex)
	}
}

// fullExportJSON reads the parts of the export file that the tests check.
type fullExportJSON struct {
	User struct {
		ID string `json:"id"`
	} `json:"user"`
	Sites []sitedata.Section `json:"sites"`
}

func TestSiteDataDelete(t *testing.T) {
	h := newHarness(t)
	site := newFakeSite(t)
	h.withSite(site)

	b := h.browser(t)
	b.signIn("https://keyforge.cards/")
	id := b.subject()

	w := b.post(base+"/account/delete", url.Values{"confirm": {"delete"}})
	if w.Code != http.StatusOK || bytes.Contains(w.Body.Bytes(), []byte("not deleted yet")) {
		t.Fatalf("delete: %d %s", w.Code, w.Body)
	}

	if calls := site.log(); len(calls) != 1 || calls[0] != "DELETE /internal/users/"+id {
		t.Fatalf("site calls = %v", calls)
	}

	if left, _ := h.store.SiteDeletes(
		context.Background(),
		h.now.Add(time.Hour),
		10,
	); len(
		left,
	) != 0 {
		t.Fatalf("pending deletes left: %+v", left)
	}
}

func TestSiteDataDeletePending(t *testing.T) {
	h := newHarness(t)
	site := newFakeSite(t)
	d := h.withSite(site)
	site.set(http.StatusServiceUnavailable)

	b := h.browser(t)
	b.signIn("https://keyforge.cards/")
	id := b.subject()

	w := b.post(base+"/account/delete", url.Values{"confirm": {"delete"}})
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte("is not deleted yet")) {
		t.Fatalf("delete with the site down: %d %s", w.Code, w.Body)
	}

	if n, _ := h.store.UserCount(context.Background()); n != 0 {
		t.Fatalf("the account must go even when a site is down: %d users", n)
	}

	ctx := context.Background()

	left, _ := h.store.SiteDeletes(ctx, h.now.Add(time.Hour), 10)
	if len(left) != 1 || left[0].UserID != id || left[0].Site != "decks" || left[0].Attempts != 1 {
		t.Fatalf("pending deletes = %+v", left)
	}

	// The retry waits for the next try.
	d.Retry(ctx)

	if n := len(site.log()); n != 1 {
		t.Fatalf("a retry before the next try called the site: %d calls", n)
	}

	site.set(http.StatusOK)

	*h.now = h.now.Add(time.Hour)
	d.Retry(ctx)

	if calls := site.log(); len(calls) != 2 || calls[1] != "DELETE /internal/users/"+id {
		t.Fatalf("site calls = %v", calls)
	}

	if left, _ := h.store.SiteDeletes(ctx, h.now.Add(time.Hour), 10); len(left) != 0 {
		t.Fatalf("pending deletes after the retry: %+v", left)
	}
}

func TestSiteDataAPIDeletePending(t *testing.T) {
	h := newHarness(t)
	site := newFakeSite(t)
	h.withSite(site)
	site.set(http.StatusInternalServerError)

	b := h.browser(t)
	b.signIn("https://keyforge.cards/")
	id := b.subject()

	w := apiDeleteWithBody(b)

	var got struct {
		Pending []string `json:"pending"`
		Note    string   `json:"note"`
	}

	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusAccepted ||
		len(got.Pending) != 1 || got.Pending[0] != site.srv.URL || got.Note == "" {
		t.Fatalf("API delete with the site down: %d %s", w.Code, w.Body)
	}

	if _, err := h.store.User(context.Background(), id); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the account is still there: %v", err)
	}
}

// apiDeleteWithBody sends DELETE /api/me with the confirm body.
func apiDeleteWithBody(b *browser) *httptest.ResponseRecorder {
	b.t.Helper()

	r := httptest.NewRequest(
		http.MethodDelete,
		base+"/api/me",
		strings.NewReader(`{"confirm":"delete"}`),
	)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Sec-Fetch-Site", "same-origin")

	for k, v := range b.cookies {
		r.AddCookie(&http.Cookie{Name: k, Value: v})
	}

	w := httptest.NewRecorder()
	b.h.h.ServeHTTP(w, r)

	return w
}

func TestSiteDataAdminDelete(t *testing.T) {
	h := newHarness(t)
	site := newFakeSite(t)
	h.withSite(site)
	site.set(http.StatusServiceUnavailable)

	admin := h.browser(t)
	admin.signIn("https://keyforge.cards/")
	h.srv.svc.Config.Admins = []string{admin.subject()}
	admin.signIn("https://keyforge.cards/")

	h.google.ext.Subject, h.google.ext.Email = "g-2", "bob@example.com"
	bob := h.browser(t)
	bob.signIn("https://keyforge.cards/")
	id := bob.subject()

	w := adminRequest(admin, "/users/"+id+"/delete", http.MethodPost, url.Values{"confirm": {id}})
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte("is pending")) {
		t.Fatalf("admin delete with the site down: %d %s", w.Code, w.Body)
	}

	if calls := site.log(); len(calls) != 1 || calls[0] != "DELETE /internal/users/"+id {
		t.Fatalf("site calls = %v", calls)
	}

	w = adminRequest(admin, "/users/"+store.NewID()+"/delete", http.MethodPost, nil)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("a delete without the confirm: %d", w.Code)
	}

	missing := store.NewID()

	w = adminRequest(
		admin,
		"/users/"+missing+"/delete",
		http.MethodPost,
		url.Values{"confirm": {missing}},
	)
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte("No user has that ID")) {
		t.Fatalf("a delete of an unknown user: %d", w.Code)
	}

	if left, _ := h.store.SiteDeletes(
		context.Background(),
		h.now.Add(time.Hour),
		10,
	); len(
		left,
	) != 1 {
		t.Fatalf("an unknown user got a pending delete: %+v", left)
	}
}
