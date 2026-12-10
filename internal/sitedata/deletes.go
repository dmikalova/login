package sitedata

import (
	"context"
	"log/slog"
	"time"

	"github.com/dmikalova/login/internal/store"
)

// The retry rules of the pending deletes.
const (
	// RetryInterval is how often Run tries the pending deletes again.
	RetryInterval = 5 * time.Minute
	// firstBackoff is the wait after the first failed try. Each failed try
	// doubles it, up to maxBackoff.
	firstBackoff = 5 * time.Minute
	maxBackoff   = 6 * time.Hour
	// AlertAfter is the number of failed tries that sends the alert to the
	// admin inbox.
	AlertAfter = 3
	// retryBatch is the most pending deletes of one Retry.
	retryBatch = 50
	// maxError is the most characters of a stored error.
	maxError = 300
)

// Queue is the part of store.Store that keeps the pending deletes.
type Queue interface {
	AddSiteDeletes(ctx context.Context, userID string, sites []string, now time.Time) error
	SiteDeletes(ctx context.Context, due time.Time, limit int) ([]store.SiteDelete, error)
	FinishSiteDelete(ctx context.Context, userID, site string) error
	FailSiteDelete(ctx context.Context, d store.SiteDelete) error
}

// Deletes deletes the data of a deleted account on each site. It keeps a
// pending delete for each site in the store until the site confirms it, so
// a site that is down gets the delete later. Nothing is left behind
// without a row in the store and a line in the log.
type Deletes struct {
	Client *Client
	Queue  Queue
	// Alert tells the admin about a delete that failed AlertAfter times.
	// Nil only logs it.
	Alert func(ctx context.Context, d store.SiteDelete)
	Log   *slog.Logger
	Now   func() time.Time
}

// Enabled reports whether d has a site.
func (d *Deletes) Enabled() bool { return d != nil && d.Client.Enabled() }

// Plan stores a pending delete for each site. Call it before the account
// delete: a crash after it leaves a delete to retry, never data without a
// delete.
func (d *Deletes) Plan(ctx context.Context, userID string) error {
	if !d.Enabled() {
		return nil
	}

	return d.Queue.AddSiteDeletes(ctx, userID, d.Client.Names(), d.now())
}

// Try runs the pending deletes of a user now. It returns the origins of
// the sites that did not confirm the delete. Retry tries them again later.
func (d *Deletes) Try(ctx context.Context, userID string) []string {
	if !d.Enabled() {
		return nil
	}

	var failed []string

	for _, name := range d.Client.Names() {
		p := store.SiteDelete{UserID: userID, Site: name}
		if !d.one(ctx, p) {
			s, _ := d.Client.Site(name)
			failed = append(failed, s.Origin)
		}
	}

	return failed
}

// Retry runs the pending deletes whose next try is due.
func (d *Deletes) Retry(ctx context.Context) {
	if d == nil || d.Queue == nil {
		return
	}

	due, err := d.Queue.SiteDeletes(ctx, d.now(), retryBatch)
	if err != nil {
		d.log().Error("site data: read the pending deletes", "error", err)

		return
	}

	for _, p := range due {
		d.one(ctx, p)
	}
}

// Run calls Retry at once and then every interval until ctx ends.
func (d *Deletes) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()

	for {
		d.Retry(ctx)

		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// one tries one pending delete and stores the result. It reports whether
// the site confirmed the delete.
func (d *Deletes) one(ctx context.Context, p store.SiteDelete) bool {
	site, ok := d.Client.Site(p.Site)
	if !ok {
		// The site left the config. Its pending delete stays for the admin.
		d.log().Error("site data: a pending delete names a site that is not configured",
			"site", p.Site, "user", p.UserID)

		return false
	}

	err := d.Client.Delete(ctx, site, p.UserID)
	if err == nil {
		if err := d.Queue.FinishSiteDelete(ctx, p.UserID, p.Site); err != nil {
			// The row stays, so a later try deletes again. A second delete
			// on the site is harmless.
			d.log().Error("site data: remove a done delete", "site", p.Site, "error", err)
		}

		d.log().Info("site data: deleted", "site", p.Site, "user", p.UserID)

		return true
	}

	p.Attempts++
	p.NextAt = d.now().Add(backoff(p.Attempts))
	p.LastError = clip(err.Error())

	d.log().Error("site data: the delete failed; it is tried again later",
		"site", p.Site, "user", p.UserID, "attempts", p.Attempts, "next", p.NextAt, "error", err)

	if err := d.Queue.FailSiteDelete(ctx, p); err != nil {
		d.log().Error("site data: store a failed delete", "site", p.Site, "error", err)
	}

	if p.Attempts == AlertAfter && d.Alert != nil {
		d.Alert(ctx, p)
	}

	return false
}

// backoff returns the wait after a number of failed tries.
func backoff(attempts int) time.Duration {
	wait := firstBackoff
	for i := 1; i < attempts && wait < maxBackoff; i++ {
		wait *= 2
	}

	return min(wait, maxBackoff)
}

func clip(s string) string {
	if r := []rune(s); len(r) > maxError {
		return string(r[:maxError])
	}

	return s
}

func (d *Deletes) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}

	return time.Now()
}

func (d *Deletes) log() *slog.Logger {
	if d.Log != nil {
		return d.Log
	}

	return slog.Default()
}
