package avatar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dmikalova/keyforge-data/card"
)

// DefaultURL is the pointer file of the published dataset.
const DefaultURL = "https://storage.googleapis.com/mklv-keyforge-cards-public/" + card.LatestPath

// DefaultInterval is the time between two checks of the dataset.
const DefaultInterval = 30 * time.Minute

const (
	maxDataset = 256 << 20
	maxPointer = 64 << 10
)

// Source gives the current index.
type Source interface {
	// Current returns the index, or nil before the first load.
	Current() *Index
}

// Static is a Source with one index.
type Static struct{ ix *Index }

// NewStatic returns a Source of a dataset.
func NewStatic(ds *card.Dataset) Static { return Static{ix: Build(ds)} }

// Current returns the index.
func (s Static) Current() *Index { return s.ix }

// Loader reads the dataset from the public bucket and reads it again when it
// changes. On an error it keeps the last good index.
type Loader struct {
	URL  string
	HTTP *http.Client
	Log  *slog.Logger

	ix      atomic.Pointer[Index]
	mu      sync.Mutex
	version string
}

// NewLoader returns a Loader of the pointer URL.
func NewLoader(url string, log *slog.Logger) *Loader {
	if log == nil {
		log = slog.Default()
	}

	return &Loader{URL: url, HTTP: &http.Client{Timeout: time.Minute}, Log: log}
}

// Current returns the index of the last good dataset, or nil.
func (l *Loader) Current() *Index { return l.ix.Load() }

// Refresh reads the pointer file, and the dataset when its version changed.
func (l *Loader) Refresh(ctx context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	var latest card.Latest
	if err := l.getJSON(ctx, l.URL, maxPointer, &latest); err != nil {
		return fmt.Errorf("the dataset pointer: %w", err)
	}

	if latest.Version == "" || latest.URL == "" {
		return errors.New("the dataset pointer has no version")
	}

	if latest.Version == l.version {
		return nil
	}

	var ds card.Dataset
	if err := l.getJSON(ctx, latest.URL, maxDataset, &ds); err != nil {
		return fmt.Errorf("the dataset %s: %w", latest.Version, err)
	}

	ix := Build(&ds)
	l.ix.Store(ix)
	l.version = latest.Version
	l.Log.Info("avatar cards loaded", "version", latest.Version, "cards", ix.Len())

	return nil
}

func (l *Loader) getJSON(ctx context.Context, url string, limit int64, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}

	resp, err := l.HTTP.Do(req)
	if err != nil {
		return err
	}

	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return errors.New(resp.Status)
	}

	return json.NewDecoder(io.LimitReader(resp.Body, limit)).Decode(v)
}

// Run reads the dataset at each interval until ctx ends.
func (l *Loader) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := l.Refresh(ctx); err != nil && ctx.Err() == nil {
				l.Log.Warn("refresh the avatar cards", "error", err)
			}
		}
	}
}
