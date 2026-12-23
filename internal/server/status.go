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

// Site is one keyforge.cards site in the status panel of the admin hub.
type Site struct {
	Name string
	// URL is the origin, for example https://chains.keyforge.cards.
	URL string
}

// DefaultSites are the keyforge.cards sites. Each serves GET /health. The
// hub also asks GET /version (client.VersionHandler); a site without it
// shows "not exposed".
var DefaultSites = []Site{
	{"keyforge.cards", "https://keyforge.cards"},
	{"amasser", "https://amasser.keyforge.cards"},
	{"gallery", "https://gallery.keyforge.cards"},
	{"decks", "https://decks.keyforge.cards"},
	{"keyfordle", "https://keyfordle.keyforge.cards"},
	{"chains", "https://chains.keyforge.cards"},
	{"bingo", "https://bingo.keyforge.cards"},
	{"learn", "https://learn.keyforge.cards"},
	{"codex", "https://codex.keyforge.cards"},
	{"login", "https://login.keyforge.cards"},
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
	st := web.SiteStatus{Name: s.Name, URL: s.URL, Admin: s.URL + "/admin"}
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
