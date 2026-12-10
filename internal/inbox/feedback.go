package inbox

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/dmikalova/login/internal/idtoken"
	"github.com/dmikalova/login/internal/store"
)

// The limits of a feedback post.
const (
	maxFeedbackBody = 16 << 10
	maxSite         = 100
	maxFeedTitle    = 300
	maxFeedText     = 10000
	maxFields       = 30
	maxFieldName    = 100
	maxFieldValue   = 2000
)

// followUps are the follow-up channels that an item keeps.
var followUps = map[string]bool{"": true, "email": true, "discord": true}

// FeedbackPost is the body of POST /hooks/feedback: one message of the
// feedback form of a site. The mklv-ui feedback.Inbox sender posts it.
type FeedbackPost struct {
	// Site is the host of the site, such as "gallery.keyforge.cards".
	Site  string `json:"site"`
	Title string `json:"title"`
	Body  string `json:"body"`
	// Page is the page URL of the message, or "".
	Page   string             `json:"page,omitempty"`
	Fields []store.InboxField `json:"fields,omitempty"`
	// Account is the account ID of a reader who asks for a follow-up.
	Account string `json:"account,omitempty"`
	// FollowUp is "email" or "discord" with an Account, or "".
	FollowUp string `json:"follow_up,omitempty"`
}

// Checker returns the service account of a hook request.
type Checker interface {
	Check(ctx context.Context, r *http.Request) (string, error)
}

// Feedback returns the handler of POST /hooks/feedback. It takes a post
// only with a Google ID token of an allowed service account (package
// idtoken). It answers 201 with the item ID: {"id": 12}.
func (b *Inbox) Feedback(c Checker) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sender, err := c.Check(r.Context(), r)

		switch {
		case errors.Is(err, idtoken.ErrNotAllowed):
			b.Log.Warn("inbox: feedback from an account that is not allowed", "account", sender)
			http.Error(w, "not allowed", http.StatusForbidden)

			return
		case err != nil:
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "a Google ID token is required", http.StatusUnauthorized)

			return
		}

		var p FeedbackPost

		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxFeedbackBody))
		if err := dec.Decode(&p); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)

			return
		}

		it, ok := feedbackItem(p)
		if !ok {
			http.Error(w, "bad request", http.StatusBadRequest)

			return
		}

		id, err := b.Add(r.Context(), it)
		if err != nil {
			b.Log.Error("inbox: feedback not stored", "err", err, "site", it.Site)
			http.Error(w, "the inbox failed", http.StatusInternalServerError)

			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]int64{"id": id})
	})
}

// feedbackItem checks a post and makes its item. It cuts the long values.
// It reports false for a post without a title or with a bad value.
func feedbackItem(p FeedbackPost) (store.InboxItem, bool) {
	title := strings.TrimSpace(p.Title)
	if title == "" || !utf8.ValidString(p.Body) || !followUps[p.FollowUp] {
		return store.InboxItem{}, false
	}

	it := store.InboxItem{
		Kind:     store.InboxFeedback,
		Site:     clip(strings.TrimSpace(p.Site), maxSite),
		Title:    clip(title, maxFeedTitle),
		Body:     clip(p.Body, maxFeedText),
		Fields:   []store.InboxField{},
		FollowUp: p.FollowUp,
	}

	if p.Account != "" && p.FollowUp != "" {
		it.AccountID = p.Account
	} else {
		it.FollowUp = ""
	}

	if page := strings.TrimSpace(p.Page); page != "" {
		it.Fields = append(it.Fields, store.InboxField{
			Name: "Page", Value: clip(page, maxFieldValue),
		})
	}

	for _, f := range p.Fields[:min(len(p.Fields), maxFields)] {
		name := strings.TrimSpace(f.Name)
		if name == "" {
			continue
		}

		it.Fields = append(it.Fields, store.InboxField{
			Name: clip(name, maxFieldName), Value: clip(f.Value, maxFieldValue),
		})
	}

	return it, true
}
