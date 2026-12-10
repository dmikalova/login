// Package inbox keeps the messages of the admin inbox: the feedback of the
// keyforge.cards sites, the email to support@keyforge.cards, and the
// bounces and complaints of the login email.
//
// Each message becomes an item in the store first. Then the inbox posts a
// short notice to Discord: the kind, the title and a link to the item on
// the admin hub. The notice has no message text and no email address. The
// maintainer reads the item on the admin hub and resolves it there.
//
// SES saves the raw email to S3 before it publishes to SNS, so an email
// that the inbox drops (spam or a virus) is still in S3.
package inbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dmikalova/mklv-ui/ratelimit"

	"github.com/dmikalova/login/internal/store"
)

// The limits of the Discord notices.
const (
	maxTitle = 200
	postWait = 10 * time.Second
	// The posts per rateEvery, after a burst of rateBurst.
	rateEvery = 2 * time.Minute
	rateBurst = 20
	rateKey   = "discord"
)

// The colors of the notices.
const (
	colorMail     = 0x5865F2
	colorFeedback = 0xF5A623
	colorWarn     = 0xED4245
)

// Store is the part of store.Store that the inbox uses.
type Store interface {
	AddInboxItem(ctx context.Context, it store.InboxItem) (int64, error)
}

// Inbox stores the items and posts a notice of each to Discord.
type Inbox struct {
	Store Store
	// WebhookURL is the Discord webhook of the notices. Empty turns the
	// notices off: the items are still stored.
	WebhookURL string
	// ItemURL is the URL prefix of an item on the admin hub, such as
	// "https://admin.keyforge.cards/inbox/". The notice links to it.
	ItemURL string
	// HTTP posts to Discord. Nil gets a client with a timeout.
	HTTP *http.Client
	Log  *slog.Logger
	Now  func() time.Time

	bucket *ratelimit.Bucket
}

// New returns an Inbox.
func New(s Store, webhookURL, itemURL string, log *slog.Logger) *Inbox {
	return &Inbox{
		Store:      s,
		WebhookURL: strings.TrimSpace(webhookURL),
		ItemURL:    itemURL,
		Log:        log,
		bucket:     ratelimit.NewBucket(rateEvery, rateBurst),
	}
}

// Add stores an item, then posts its notice. A failed notice is only
// logged: the item is safe in the store.
func (b *Inbox) Add(ctx context.Context, it store.InboxItem) (int64, error) {
	it.CreatedAt = b.now()

	id, err := b.Store.AddInboxItem(ctx, it)
	if err != nil {
		return 0, fmt.Errorf("store the inbox item: %w", err)
	}

	b.notice(ctx, id, it)

	return id, nil
}

// notice posts the short Discord notice of item id.
func (b *Inbox) notice(ctx context.Context, id int64, it store.InboxItem) {
	if b.WebhookURL == "" {
		return
	}

	if b.bucket == nil {
		b.bucket = ratelimit.NewBucket(rateEvery, rateBurst)
	}

	if !b.bucket.Allow(rateKey, 1, b.now()) {
		b.Log.Warn("inbox: Discord rate limit, no notice (the item is stored)", "item", id)

		return
	}

	if err := b.post(ctx, noticeEmbed(id, it, b.ItemURL)); err != nil {
		b.Log.Error("inbox: Discord post failed", "err", err, "item", id)
	}
}

type embed struct {
	Title       string `json:"title"`
	URL         string `json:"url,omitempty"`
	Description string `json:"description,omitempty"`
	Color       int    `json:"color,omitempty"`
}

// kindNames are the names of the kinds in a notice.
var kindNames = map[string]string{
	store.InboxFeedback:  "💬 New feedback",
	store.InboxEmail:     "📨 New email",
	store.InboxBounce:    "↩️ Login email bounced",
	store.InboxComplaint: "🚫 Login email marked as spam",
	store.InboxEvent:     "⚠️ SES event",
	store.InboxSiteData:  "🗑️ Site data delete failed",
}

// noticeEmbed is the notice of an item: the kind, the number, the title
// and the link. It has no message text and no address.
func noticeEmbed(id int64, it store.InboxItem, itemURL string) embed {
	link := itemURL + strconv.FormatInt(id, 10)

	name, ok := kindNames[it.Kind]
	if !ok {
		name = "New item"
	}

	color := colorWarn

	switch it.Kind {
	case store.InboxFeedback:
		color = colorFeedback
	case store.InboxEmail:
		color = colorMail
	}

	title := clip(it.Title, maxTitle)
	if it.Site != "" && !strings.Contains(title, it.Site) {
		title = it.Site + ": " + title
	}

	return embed{
		Title:       name + " #" + strconv.FormatInt(id, 10),
		URL:         link,
		Description: title + "\n" + link,
		Color:       color,
	}
}

func (b *Inbox) post(ctx context.Context, e embed) error {
	body, err := json.Marshal(map[string]any{
		"username": "keyforge.cards inbox",
		"embeds":   []embed{e},
		// No mention in a title can ping anyone.
		"allowed_mentions": map[string]any{"parse": []string{}},
	})
	if err != nil {
		return fmt.Errorf("encode: %w", err)
	}

	ctx, cancel := context.WithTimeout(ctx, postWait)
	defer cancel()

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		b.WebhookURL,
		bytes.NewReader(body),
	)
	if err != nil {
		return errors.New("bad webhook URL")
	}

	req.Header.Set("Content-Type", "application/json")

	client := b.HTTP
	if client == nil {
		client = &http.Client{Timeout: postWait}
	}

	res, err := client.Do(req)
	if err != nil {
		return errors.New("webhook unreachable")
	}
	defer func() { _ = res.Body.Close() }()

	if res.StatusCode/100 != 2 {
		return fmt.Errorf("webhook status %d", res.StatusCode)
	}

	return nil
}

func (b *Inbox) now() time.Time {
	if b.Now != nil {
		return b.Now()
	}

	return time.Now()
}

func orNone(s, none string) string {
	if strings.TrimSpace(s) == "" {
		return none
	}

	return s
}

// clip cuts s to at most n runes.
func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}

	return string(r[:n-1]) + "…"
}

// SiteDeleteAlert stores an item for a delete of the data of a deleted
// account on a site that keeps failing, and posts its notice. The item has
// the user ID and the error, never other user data.
func (b *Inbox) SiteDeleteAlert(ctx context.Context, d store.SiteDelete) {
	it := store.InboxItem{
		Kind:  store.InboxSiteData,
		Site:  d.Site,
		Title: "The delete of the data of a deleted account keeps failing",
		Body: "The service tries again automatically. Make sure that the site is up " +
			"and that it takes the ID token of the login service.",
		Fields: []store.InboxField{
			{Name: "User ID", Value: d.UserID},
			{Name: "Failed tries", Value: strconv.Itoa(d.Attempts)},
			{Name: "Next try", Value: d.NextAt.UTC().Format(time.RFC3339)},
			{Name: "Last error", Value: d.LastError},
		},
	}

	if _, err := b.Add(ctx, it); err != nil {
		b.Log.Error("inbox: store the site delete alert", "error", err, "site", d.Site)
	}
}
