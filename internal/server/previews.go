package server

import (
	"context"
	"html"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"sync"
	"time"

	kfui "github.com/dmikalova/keyforge-ui"

	"github.com/dmikalova/login/internal/web"
)

// previewTTL is how long the hub keeps the link previews before it reads
// the home pages again.
const previewTTL = 5 * time.Minute

// previewPageBytes bounds the read of a home page: the meta tags are in the
// head.
const previewPageBytes = 256 << 10

var (
	ogImageMeta  = regexp.MustCompile(`<meta property="og:image" content="([^"]+)"`)
	ogWidthMeta  = regexp.MustCompile(`<meta property="og:image:width" content="(\d+)"`)
	ogHeightMeta = regexp.MustCompile(`<meta property="og:image:height" content="(\d+)"`)
)

// previewSite is one app on the Previews page, with the URL of its home
// page.
type previewSite struct {
	App  kfui.App
	Home string
}

// previewChecker reads the link preview of each home page, as a chat app
// sees it.
type previewChecker struct {
	sites []previewSite
	http  *http.Client
	now   func() time.Time

	mu      sync.Mutex
	last    []web.PreviewRow
	checked time.Time
}

func newPreviewChecker(c *http.Client, now func() time.Time) *previewChecker {
	if c == nil {
		c = &http.Client{Timeout: 4 * time.Second}
	}

	sites := make([]previewSite, 0, len(kfui.Apps))
	for _, a := range kfui.Apps {
		sites = append(sites, previewSite{App: a, Home: a.URL() + "/"})
	}

	return &previewChecker{sites: sites, http: c, now: now}
}

// Rows returns the previews of every app, at most previewTTL old. The
// tiles are live too: a new random seed at each read.
func (c *previewChecker) Rows(ctx context.Context) []web.PreviewRow {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.last != nil && c.now().Sub(c.checked) < previewTTL {
		return c.last
	}

	out := make([]web.PreviewRow, len(c.sites))
	seed := kfui.RandomTileSeed()

	var wg sync.WaitGroup

	for i, s := range c.sites {
		wg.Go(func() { out[i] = c.one(ctx, s, seed) })
	}

	wg.Wait()

	c.last, c.checked = out, c.now()

	return out
}

func (c *previewChecker) one(ctx context.Context, s previewSite, seed int) web.PreviewRow {
	a := s.App
	row := web.PreviewRow{
		Name:   a.Name,
		URL:    a.URL(),
		Width:  kfui.PreviewWidth,
		Height: kfui.PreviewHeight,
		Tile:   web.Asset(a.TileFile()),
	}

	if img, w, h, ok := c.ogImage(ctx, s.Home); ok {
		row.Preview, row.Width, row.Height, row.Live = img, w, h, true
	} else {
		row.Preview = web.Asset(a.PreviewFile())
	}

	if img, ok := a.RandomDecklist(seed); ok {
		row.Tile, row.TileLive = img, true
	} else if img, _, ok := a.LiveTile(seed); ok {
		row.Tile, row.TileLive = img, true
	}

	return row
}

// ogImage returns the og:image of the page at url, with its size, and false
// if the page has none.
func (c *previewChecker) ogImage(ctx context.Context, url string) (string, int, int, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", 0, 0, false
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return "", 0, 0, false
	}

	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return "", 0, 0, false
	}

	page, err := io.ReadAll(io.LimitReader(resp.Body, previewPageBytes))
	if err != nil {
		return "", 0, 0, false
	}

	m := ogImageMeta.FindSubmatch(page)
	if m == nil {
		return "", 0, 0, false
	}

	return html.UnescapeString(string(m[1])),
		metaInt(ogWidthMeta, page, kfui.PreviewWidth),
		metaInt(ogHeightMeta, page, kfui.PreviewHeight),
		true
}

// metaInt returns the number of the meta tag re in page, or def.
func metaInt(re *regexp.Regexp, page []byte, def int) int {
	m := re.FindSubmatch(page)
	if m == nil {
		return def
	}

	n, err := strconv.Atoi(string(m[1]))
	if err != nil || n <= 0 {
		return def
	}

	return n
}
