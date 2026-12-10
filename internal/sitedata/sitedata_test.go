package sitedata

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dmikalova/login/internal/store"
)

const userID = "00000000-0000-4000-8000-0000000000a1"

var t0 = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

// site serves the endpoints with a status, and counts the calls.
func site(t *testing.T, status *atomic.Int32, calls *atomic.Int32) (*httptest.Server, Site) {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)

		if r.Header.Get("Authorization") != "Bearer token-for-"+"http://"+r.Host {
			w.WriteHeader(http.StatusUnauthorized)

			return
		}

		w.WriteHeader(int(status.Load()))

		if r.Method == http.MethodGet && status.Load() == http.StatusOK {
			_, _ = io.WriteString(w, `{"marks":[]}`)
		}
	}))
	t.Cleanup(srv.Close)

	return srv, Site{Name: "decks", Origin: srv.URL}
}

func client(srv *httptest.Server, sites ...Site) *Client {
	return &Client{
		Sites: sites,
		Token: func(_ context.Context, audience string) (string, error) {
			return "token-for-" + audience, nil
		},
		HTTP: srv.Client(),
	}
}

func TestParseSites(t *testing.T) {
	got, err := ParseSites(" Decks=https://decks.keyforge.cards/ ,\ngames=http://localhost:8081")
	if err != nil || len(got) != 2 || got[0] != (Site{"decks", "https://decks.keyforge.cards"}) ||
		got[1].Origin != "http://localhost:8081" {
		t.Fatalf("ParseSites = %+v, %v", got, err)
	}

	if got, err := ParseSites(""); err != nil || got != nil {
		t.Fatalf("empty = %+v, %v", got, err)
	}

	for _, bad := range []string{"decks", "=https://x", "a=ftp://x", "a=https://x/p", "a=https://x,a=https://y"} {
		if _, err := ParseSites(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestExport(t *testing.T) {
	var okStatus, okCalls, downStatus, downCalls atomic.Int32

	okStatus.Store(http.StatusOK)
	downStatus.Store(http.StatusInternalServerError)

	up, upSite := site(t, &okStatus, &okCalls)
	_, downSite := site(t, &downStatus, &downCalls)
	downSite.Name = "games"

	c := client(up, upSite, downSite)

	got := c.Export(context.Background(), userID)
	if len(got) != 2 {
		t.Fatalf("sections = %+v", got)
	}

	if got[0].Site != "decks" || got[0].Status != StatusOK ||
		string(got[0].Data) != `{"marks":[]}` {
		t.Errorf("the site that answers = %+v", got[0])
	}

	if got[1].Site != "games" || got[1].Status != StatusUnavailable || got[1].Data != nil ||
		!strings.Contains(got[1].Note, downSite.Origin) {
		t.Errorf("the site that fails = %+v", got[1])
	}

	if okCalls.Load() != 1 || downCalls.Load() != 1 {
		t.Errorf("calls = %d, %d", okCalls.Load(), downCalls.Load())
	}

	var off *Client
	if got := off.Export(context.Background(), userID); got == nil || len(got) != 0 {
		t.Errorf("no sites = %#v", got)
	}
}

func TestExportBadToken(t *testing.T) {
	var status, calls atomic.Int32

	status.Store(http.StatusOK)

	srv, s := site(t, &status, &calls)
	c := client(srv, s)
	c.Token = func(context.Context, string) (string, error) { return "", errors.New("no metadata server") }

	if got := c.Export(
		context.Background(),
		userID,
	); got[0].Status != StatusUnavailable ||
		calls.Load() != 0 {
		t.Fatalf("without a token = %+v, %d calls", got, calls.Load())
	}
}

func TestDelete(t *testing.T) {
	var status, calls atomic.Int32

	srv, s := site(t, &status, &calls)
	c := client(srv, s)

	for _, code := range []int{http.StatusNoContent, http.StatusOK} {
		status.Store(int32(code))

		if err := c.Delete(context.Background(), s, userID); err != nil {
			t.Errorf("%d: %v", code, err)
		}
	}

	for _, code := range []int{http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusServiceUnavailable} {
		status.Store(int32(code))

		err := c.Delete(context.Background(), s, userID)
		if err == nil {
			t.Errorf("%d counts as done", code)
		} else if strings.Contains(err.Error(), userID) {
			t.Errorf("the error names the user: %v", err)
		}
	}

	srv.Close()

	if err := c.Delete(
		context.Background(),
		s,
		userID,
	); err == nil ||
		strings.Contains(err.Error(), userID) {
		t.Errorf("a site that is down: %v", err)
	}
}

func TestDeletesRetryAndAlert(t *testing.T) {
	var status, calls atomic.Int32

	status.Store(http.StatusServiceUnavailable)

	srv, s := site(t, &status, &calls)
	now := t0
	q := store.NewMemory()

	var alerts []store.SiteDelete

	d := &Deletes{
		Client: client(srv, s),
		Queue:  q,
		Alert:  func(_ context.Context, p store.SiteDelete) { alerts = append(alerts, p) },
		Now:    func() time.Time { return now },
	}
	ctx := context.Background()

	if err := d.Plan(ctx, userID); err != nil {
		t.Fatal(err)
	}

	if failed := d.Try(ctx, userID); len(failed) != 1 || failed[0] != s.Origin {
		t.Fatalf("Try = %v", failed)
	}

	for want := 2; want <= AlertAfter+1; want++ {
		now = now.Add(maxBackoff)
		d.Retry(ctx)

		rows, _ := q.SiteDeletes(ctx, now.Add(maxBackoff), 10)
		if len(rows) != 1 || rows[0].Attempts != want || rows[0].LastError == "" {
			t.Fatalf("after try %d: %+v", want, rows)
		}
	}

	if len(alerts) != 1 || alerts[0].Attempts != AlertAfter || alerts[0].UserID != userID {
		t.Fatalf("alerts = %+v", alerts)
	}

	status.Store(http.StatusNoContent)

	now = now.Add(maxBackoff)
	d.Retry(ctx)

	if rows, _ := q.SiteDeletes(ctx, now.Add(maxBackoff), 10); len(rows) != 0 {
		t.Fatalf("rows after the site came back: %+v", rows)
	}
}

func TestDeletesOff(t *testing.T) {
	var d *Deletes

	if d.Enabled() || d.Plan(context.Background(), userID) != nil ||
		d.Try(context.Background(), userID) != nil {
		t.Fatal("a nil Deletes must do nothing")
	}

	d.Retry(context.Background())
}

func TestBackoff(t *testing.T) {
	cases := map[int]time.Duration{
		1:  5 * time.Minute,
		2:  10 * time.Minute,
		3:  20 * time.Minute,
		7:  320 * time.Minute,
		8:  maxBackoff,
		50: maxBackoff,
	}

	for n, want := range cases {
		if got := backoff(n); got != want {
			t.Errorf("backoff(%d) = %v, want %v", n, got, want)
		}
	}
}
