package server

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dmikalova/login/client"
	"github.com/dmikalova/login/internal/store"
)

// adminBrowser returns a browser that is signed in as an admin.
func adminBrowser(t *testing.T, h *harness) (*browser, string) {
	t.Helper()

	b := h.browser(t)
	b.signIn("https://keyforge.cards/")

	c, err := h.srv.verifier.Verify(context.Background(), b.cookies[client.CookieName])
	if err != nil {
		t.Fatal(err)
	}

	h.srv.svc.Config.Admins = []string{c.Subject}
	b.signIn("https://keyforge.cards/")

	return b, c.Subject
}

// TestAdminInbox checks the inbox list, the item page, resolve and reopen,
// and their audit entries.
func TestAdminInbox(t *testing.T) {
	h := newHarness(t)
	b, admin := adminBrowser(t, h)
	ctx := context.Background()

	add := func(it store.InboxItem) int64 {
		t.Helper()

		id, err := h.store.AddInboxItem(ctx, it)
		if err != nil {
			t.Fatal(err)
		}

		return id
	}

	fb := add(store.InboxItem{
		Kind: store.InboxFeedback, Site: "gallery.keyforge.cards",
		Title: "gallery.keyforge.cards feedback", Body: "<b>The search</b> is slow.",
		Fields:    []store.InboxField{{Name: "Page", Value: "https://gallery.keyforge.cards/"}},
		AccountID: admin, FollowUp: "email", CreatedAt: t0,
	})
	add(store.InboxItem{Kind: store.InboxEmail, Title: "Hello", Body: "Hi", CreatedAt: t0})

	w := adminRequest(b, "/", http.MethodGet, nil)
	if !bytes.Contains(w.Body.Bytes(), []byte(`<strong>2</strong> open inbox items`)) {
		t.Fatalf("overview has no inbox count: %s", w.Body)
	}

	w = adminRequest(b, "/inbox", http.MethodGet, nil)
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`href="/inbox/1"`)) ||
		!bytes.Contains(w.Body.Bytes(), []byte("Hello")) {
		t.Fatalf("list: %d %s", w.Code, w.Body)
	}

	w = adminRequest(b, "/inbox/1", http.MethodGet, nil)
	if w.Code != http.StatusOK ||
		!bytes.Contains(w.Body.Bytes(), []byte("&lt;b&gt;The search&lt;/b&gt; is slow.")) ||
		!bytes.Contains(w.Body.Bytes(), []byte(`/users?q=`+admin)) ||
		!bytes.Contains(w.Body.Bytes(), []byte(`/inbox/1/resolve`)) {
		t.Fatalf("item: %d %s", w.Code, w.Body)
	}

	for _, path := range []string{"/inbox/99", "/inbox/x", "/inbox/0"} {
		if w := adminRequest(b, path, http.MethodGet, nil); w.Code != http.StatusNotFound {
			t.Fatalf("%s: %d", path, w.Code)
		}
	}

	w = adminRequest(b, "/inbox/1/resolve", http.MethodPost, url.Values{})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/inbox" {
		t.Fatalf("resolve: %d %s", w.Code, w.Header().Get("Location"))
	}

	it, _ := h.store.InboxItem(ctx, fb)
	if !it.Resolved() || it.ResolvedBy != admin {
		t.Fatalf("resolved item %+v", it)
	}

	if w := adminRequest(
		b,
		"/inbox",
		http.MethodGet,
		nil,
	); bytes.Contains(
		w.Body.Bytes(),
		[]byte(`href="/inbox/1"`),
	) {
		t.Fatal("the open list shows a resolved item")
	}

	if w := adminRequest(
		b,
		"/inbox?show=resolved",
		http.MethodGet,
		nil,
	); !bytes.Contains(
		w.Body.Bytes(),
		[]byte(`href="/inbox/1"`),
	) {
		t.Fatal("the resolved list has no resolved item")
	}

	w = adminRequest(b, "/inbox/1/reopen", http.MethodPost, url.Values{})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/inbox/1" {
		t.Fatalf("reopen: %d %s", w.Code, w.Header().Get("Location"))
	}

	if it, _ := h.store.InboxItem(ctx, fb); it.Resolved() {
		t.Fatal("the item is still resolved")
	}

	audit, _ := h.store.RecentAudit(ctx, 10)
	if len(audit) < 3 || audit[0].Action != "admin.inbox_reopen" ||
		audit[1].Action != "admin.inbox_resolve" || audit[2].Action != "admin.inbox_read" ||
		audit[2].Detail["item"] != "1" || audit[2].TargetID != admin {
		t.Fatalf("audit %+v", audit)
	}

	// A cross-origin resolve fails.
	w = b.do(http.MethodPost, "https://admin.keyforge.cards/inbox/1/resolve", url.Values{},
		map[string]string{"Origin": "https://chains.keyforge.cards"})
	if w.Code != http.StatusForbidden {
		t.Fatalf("cross-origin resolve: %d", w.Code)
	}

	// A person who is not an admin sees nothing.
	other := h.browser(t)
	if w := adminRequest(other, "/inbox/1", http.MethodGet, nil); w.Code == http.StatusOK {
		t.Fatal("the item page has no sign-in check")
	}
}

// TestFeedbackHookRoute checks that the feedback hook is on the admin host
// only, behind the hook rate limit.
func TestFeedbackHookRoute(t *testing.T) {
	h := newHarness(t)

	hits := 0
	h.srv.o.FeedbackHook = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++

		w.WriteHeader(http.StatusUnauthorized)
	})
	handler := h.srv.Handler()

	post := func(target string) int {
		r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(`{}`))
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)

		return w.Code
	}

	if code := post(
		"https://admin.keyforge.cards/hooks/feedback",
	); code != http.StatusUnauthorized {
		t.Fatalf("hook: %d", code)
	}

	post(base + "/hooks/feedback")

	if hits != 1 {
		t.Fatalf("hook got %d requests, want 1: it is on the login host", hits)
	}

	limited := false

	for range 40 {
		if post("https://admin.keyforge.cards/hooks/feedback") == http.StatusTooManyRequests {
			limited = true

			break
		}
	}

	if !limited {
		t.Fatal("a flood of posts got no 429")
	}
}

// TestSNSBodyLimit checks that the SNS hook takes a large email. The other
// routes keep the small limit.
func TestSNSBodyLimit(t *testing.T) {
	h := newHarness(t)

	var read int

	h.srv.o.Hook = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var buf bytes.Buffer

		n, err := buf.ReadFrom(r.Body)
		if err != nil {
			http.Error(w, "too large", http.StatusRequestEntityTooLarge)

			return
		}

		read = int(n)
	})
	handler := h.srv.Handler()

	body := strings.Repeat("x", 200<<10)
	r := httptest.NewRequest(http.MethodPost, "https://admin.keyforge.cards/hooks/sns",
		strings.NewReader(body))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)

	if read != len(body) {
		t.Fatalf("the SNS hook read %d of %d bytes (status %d)", read, len(body), w.Code)
	}
}

// TestAdminLocalTime checks that the admin pages show the times in the
// zone of the tz cookie, and in UTC without it.
func TestAdminLocalTime(t *testing.T) {
	h := newHarness(t)
	b, _ := adminBrowser(t, h)

	at := time.Date(2026, 12, 13, 20, 30, 0, 0, time.UTC)
	if _, err := h.store.AddInboxItem(context.Background(), store.InboxItem{
		Kind: store.InboxEmail, Title: "Hello", Body: "Hi", CreatedAt: at,
	}); err != nil {
		t.Fatal(err)
	}

	page := func() string {
		return adminRequest(b, "/inbox?show=all", http.MethodGet, nil).Body.String()
	}

	if got := page(); !strings.Contains(got, "2026-12-13 20:30 UTC") {
		t.Error("no UTC time without the tz cookie")
	}

	b.cookies["tz"] = "America/Los_Angeles"
	if got := page(); !strings.Contains(got, "2026-12-13 12:30 PST") {
		t.Error("no local time with the tz cookie")
	}
}

// TestAdminInboxSnooze checks snooze and wake, a bad day, and their audit
// entries.
func TestAdminInboxSnooze(t *testing.T) {
	h := newHarness(t)

	// The memory store tells snoozed items by the wall clock.
	*h.now = time.Now()
	b, _ := adminBrowser(t, h)
	ctx := context.Background()

	id, err := h.store.AddInboxItem(
		ctx,
		store.InboxItem{Kind: store.InboxEmail, Title: "Later", CreatedAt: t0},
	)
	if err != nil {
		t.Fatal(err)
	}

	path := "/inbox/" + strconv.FormatInt(id, 10)
	day := h.now.AddDate(0, 0, 7).Format(time.DateOnly)

	for _, bad := range []string{"", "x", h.now.AddDate(0, 0, -1).Format(time.DateOnly),
		h.now.AddDate(2, 0, 0).Format(time.DateOnly)} {
		w := adminRequest(b, path+"/snooze", http.MethodPost, url.Values{"until": {bad}})
		if w.Code != http.StatusBadRequest {
			t.Fatalf("snooze until %q: %d", bad, w.Code)
		}
	}

	w := adminRequest(b, path+"/snooze", http.MethodPost, url.Values{"until": {day}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/inbox" {
		t.Fatalf("snooze: %d %s", w.Code, w.Header().Get("Location"))
	}

	if it, _ := h.store.InboxItem(ctx, id); !it.Snoozed(time.Now()) {
		t.Fatalf("the item is not snoozed: %+v", it)
	}

	if w := adminRequest(b, "/inbox", http.MethodGet, nil); bytes.Contains(w.Body.Bytes(),
		[]byte(`href="`+path+`"`)) {
		t.Fatal("the open list shows a snoozed item")
	}

	w = adminRequest(b, "/inbox?show=snoozed", http.MethodGet, nil)
	if !bytes.Contains(w.Body.Bytes(), []byte(`href="`+path+`"`)) ||
		!bytes.Contains(w.Body.Bytes(), []byte("snoozed until "+day)) {
		t.Fatalf("snoozed list: %s", w.Body)
	}

	w = adminRequest(b, path+"/snooze", http.MethodPost, url.Values{"wake": {"1"}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("wake: %d", w.Code)
	}

	if it, _ := h.store.InboxItem(ctx, id); it.Snoozed(time.Now()) {
		t.Fatal("the item is still snoozed")
	}

	audit, _ := h.store.RecentAudit(ctx, 2)
	if len(audit) != 2 || audit[0].Action != "admin.inbox_wake" ||
		audit[1].Action != "admin.inbox_snooze" {
		t.Fatalf("audit %+v", audit)
	}
}
