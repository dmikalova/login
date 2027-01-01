package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/dmikalova/login/internal/web"
)

// Site is one site in the status panel of an admin hub.
type Site struct {
	Name string
	// URL is the origin, for example https://chains.keyforge.cards.
	URL string
	// NoAdmin is true for a site without pages at /admin.
	NoAdmin bool
}

// DefaultSites are the keyforge.cards sites. Each serves GET /health. The
// hub also asks GET /version (client.VersionHandler); a site without it
// shows "not exposed".
var DefaultSites = []Site{
	{Name: "keyforge.cards", URL: "https://keyforge.cards"},
	{Name: "amasser", URL: "https://amasser.keyforge.cards"},
	{Name: "gallery", URL: "https://gallery.keyforge.cards"},
	{Name: "decks", URL: "https://decks.keyforge.cards"},
	{Name: "keyfordle", URL: "https://keyfordle.keyforge.cards"},
	{Name: "chains", URL: "https://chains.keyforge.cards"},
	{Name: "bingo", URL: "https://bingo.keyforge.cards"},
	{Name: "learn", URL: "https://learn.keyforge.cards"},
	{Name: "codex", URL: "https://codex.keyforge.cards"},
	{Name: "login", URL: "https://login.keyforge.cards"},
}

// MklvSites are the sites of mklv.tech.
var MklvSites = []Site{
	{Name: "mklv.tech", URL: "https://mklv.tech", NoAdmin: true},
	{Name: "tasks", URL: "https://tasks.mklv.tech", NoAdmin: true},
	{Name: "login", URL: "https://login.mklv.tech", NoAdmin: true},
}

// statusTTL is how long the hub keeps a status before it asks again.
const statusTTL = time.Minute

type statusChecker struct {
	sites []Site
	http  *http.Client
	now   func() time.Time

	mu      sync.Mutex
	last    []web.SiteStatus
	checked time.Time
}

func newStatusChecker(sites []Site, c *http.Client, now func() time.Time) *statusChecker {
	if c == nil {
		c = &http.Client{Timeout: 4 * time.Second}
	}

	return &statusChecker{sites: sites, http: c, now: now}
}

// Check returns the status of every site, at most a minute old.
func (c *statusChecker) Check(ctx context.Context) []web.SiteStatus {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.last != nil && c.now().Sub(c.checked) < statusTTL {
		return c.last
	}

	out := make([]web.SiteStatus, len(c.sites))

	var wg sync.WaitGroup

	for i, s := range c.sites {
		wg.Go(func() { out[i] = c.one(ctx, s) })
	}

	wg.Wait()

	c.last, c.checked = out, c.now()

	return out
}

func (c *statusChecker) one(ctx context.Context, s Site) web.SiteStatus {
	st := web.SiteStatus{Name: s.Name, URL: s.URL}
	if !s.NoAdmin {
		st.Admin = s.URL + "/admin"
	}

	start := time.Now()

	code, _, err := c.get(ctx, s.URL+"/health")
	st.Latency = time.Since(start)

	switch {
	case err != nil:
		st.Health = "down"
	case code != http.StatusOK:
		st.Health = "status " + strconv.Itoa(code)
	default:
		st.Healthy = true
	}

	if code, body, err := c.get(ctx, s.URL+"/version"); err == nil && code == http.StatusOK {
		var v struct {
			Version string `json:"version"`
		}

		if json.Unmarshal(body, &v) == nil && len(v.Version) < 64 {
			st.Version = v.Version
		}
	}

	return st
}

func (c *statusChecker) get(ctx context.Context, url string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, nil, err
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, err
	}

	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<10))

	return resp.StatusCode, body, err
}
