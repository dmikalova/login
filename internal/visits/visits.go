// Package visits counts the page views of the keyforge.cards sites without
// a cookie (ADR 0002).
//
// The script of each page (mklv-ui views.js) posts the path to the login
// service. The service makes a visitor key for the day:
//
//   - A reader with a kf_session token: HMAC(salt of the day, user ID).
//   - Any other reader: HMAC(salt of the day, IP address and browser type).
//
// The salt is random for each UTC day, and the store deletes it after the
// day. So a key does not link two days, and nobody can make a stored key
// again from an IP address or a user ID. A sign-in moves the views of the
// anonymous key of the day to the account key, so one reader counts once.
package visits

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/dmikalova/login/internal/store"
)

// keyLen is the length of a visitor key in bytes.
const keyLen = 16

// MaxPath is the longest path that the counter keeps, in bytes.
const MaxPath = 200

// Keys makes the visitor keys with the salt of the day.
type Keys struct {
	Store store.Store
	Now   func() time.Time

	mu   sync.Mutex
	day  time.Time
	salt []byte
}

// Visitor is the keys of one page view.
type Visitor struct {
	Day time.Time
	// Key is the visitor key of the view.
	Key []byte
	// Fold is the anonymous key of a signed-in reader, or nil.
	Fold     []byte
	SignedIn bool
}

// For returns the keys of a view. userID is "" for a reader without a
// sign-in.
func (k *Keys) For(ctx context.Context, userID, ip, userAgent string) (Visitor, error) {
	day := store.Day(k.Now())

	salt, err := k.saltOf(ctx, day)
	if err != nil {
		return Visitor{}, err
	}

	anon := mac(salt, "anon", ip, userAgent)
	if userID == "" {
		return Visitor{Day: day, Key: anon}, nil
	}

	return Visitor{Day: day, Key: mac(salt, "user", userID), Fold: anon, SignedIn: true}, nil
}

func (k *Keys) saltOf(ctx context.Context, day time.Time) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()

	if k.salt != nil && k.day.Equal(day) {
		return k.salt, nil
	}

	fresh := make([]byte, 32)
	if _, err := rand.Read(fresh); err != nil {
		return nil, err
	}

	salt, err := k.Store.VisitSalt(ctx, day, fresh)
	if err != nil {
		return nil, err
	}

	k.day, k.salt = day, salt

	return salt, nil
}

// mac is the HMAC-SHA256 of the parts, cut to keyLen. A zero byte splits
// the parts, so two inputs cannot run into each other.
func mac(salt []byte, parts ...string) []byte {
	h := hmac.New(sha256.New, salt)
	for _, p := range parts {
		_, _ = io.WriteString(h, p)
		_, _ = h.Write([]byte{0})
	}

	return h.Sum(nil)[:keyLen]
}

// botUA matches the browser types of crawlers, link previews, test
// browsers and HTTP libraries.
var botUA = regexp.MustCompile(`(?i)bot|crawl|spider|slurp|headless|lighthouse|` +
	`pagespeed|preview|externalhit|webindexer|python|curl|wget|go-http|okhttp|` +
	`java/|node-fetch|axios|phantom|puppeteer|playwright|selenium|electron`)

// IsBot reports whether a browser type is not a person's browser.
func IsBot(userAgent string) bool {
	return !strings.HasPrefix(userAgent, "Mozilla/5.0 (") || botUA.MatchString(userAgent)
}

// Path cleans the path of a view. It keeps the path only: no query, no
// fragment. It returns false for a value that is not a path.
func Path(raw string) (string, bool) {
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw = raw[:i]
	}

	if !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || len(raw) > MaxPath {
		return "", false
	}

	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return "", false
		}
	}

	if len(raw) > 1 {
		raw = strings.TrimSuffix(raw, "/")
	}

	return raw, true
}
