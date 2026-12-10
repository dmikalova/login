package inbox

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dmikalova/login/internal/idtoken"
	"github.com/dmikalova/login/internal/store"
)

// fakeChecker passes the token "good" as the gallery service account and
// the token "other" as an account that is not allowed.
type fakeChecker struct{}

func (fakeChecker) Check(_ context.Context, r *http.Request) (string, error) {
	switch r.Header.Get("Authorization") {
	case "Bearer good":
		return "keyforge-gallery-run@example.iam.gserviceaccount.com", nil
	case "Bearer other":
		return "x@example.com", idtoken.ErrNotAllowed
	case "":
		return "", idtoken.ErrNoToken
	default:
		return "", idtoken.ErrBadToken
	}
}

func postFeedback(h http.Handler, token, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/hooks/feedback", strings.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}

	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	return w
}

// TestFeedback checks that a good post is stored with its fields and that
// the notice has the site, the title and the link, not the message.
func TestFeedback(t *testing.T) {
	b, mem, got := setup(t)
	u, _, err := mem.CreateUser(context.Background(), store.User{Name: "Ada"},
		store.Identity{Provider: store.ProviderGoogle, Subject: "g-1"})
	if err != nil {
		t.Fatal(err)
	}

	h := b.Feedback(fakeChecker{})

	w := postFeedback(h, "good", `{"site":"gallery.keyforge.cards",`+
		`"title":"gallery.keyforge.cards feedback","body":"The search is slow @everyone",`+
		`"page":"https://gallery.keyforge.cards/?q=troll",`+
		`"fields":[{"name":"Day","value":"2026-12-10"},{"name":"","value":"dropped"}],`+
		`"account":"`+u.ID+`","follow_up":"email"}`)
	if w.Code != http.StatusCreated || !bytes.Contains(w.Body.Bytes(), []byte(`"id":1`)) {
		t.Fatalf("post: %d %s", w.Code, w.Body)
	}

	it := items(t, mem)[0]
	if it.Kind != store.InboxFeedback || it.Site != "gallery.keyforge.cards" ||
		it.Body != "The search is slow @everyone" || it.AccountID != u.ID ||
		it.FollowUp != "email" || len(it.Fields) != 2 || it.Fields[0].Name != "Page" ||
		it.Fields[1].Value != "2026-12-10" {
		t.Fatalf("item %+v", it)
	}

	e := (*got)[0].Embeds[0]
	if e.Title != "💬 New feedback #1" || e.URL != itemURL+"1" ||
		!strings.Contains(e.Description, "gallery.keyforge.cards feedback") ||
		strings.Contains(e.Description, "slow") {
		t.Fatalf("embed %+v", e)
	}
}

// TestFeedbackRefused checks the posts that the hook refuses.
func TestFeedbackRefused(t *testing.T) {
	b, mem, got := setup(t)
	h := b.Feedback(fakeChecker{})
	good := `{"site":"gallery.keyforge.cards","title":"t","body":"b"}`

	cases := []struct {
		name, token, body string
		want              int
	}{
		{"no token", "", good, http.StatusUnauthorized},
		{"bad token", "forged", good, http.StatusUnauthorized},
		{"not allowed", "other", good, http.StatusForbidden},
		{"not JSON", "good", "message", http.StatusBadRequest},
		{"no title", "good", `{"body":"b"}`, http.StatusBadRequest},
		{"bad follow-up", "good", `{"title":"t","follow_up":"phone"}`, http.StatusBadRequest},
	}

	for _, c := range cases {
		if w := postFeedback(h, c.token, c.body); w.Code != c.want {
			t.Errorf("%s: %d, want %d", c.name, w.Code, c.want)
		}
	}

	if len(*got) != 0 || len(items(t, mem)) != 0 {
		t.Fatalf("a refused post got through: %d posts", len(*got))
	}
}

// TestFeedbackItem checks the limits and the follow-up rules.
func TestFeedbackItem(t *testing.T) {
	it, ok := feedbackItem(FeedbackPost{
		Title: "t", Body: strings.Repeat("x", maxFeedText+10), Account: "a",
	})
	if !ok || len([]rune(it.Body)) != maxFeedText || it.AccountID != "" || it.FollowUp != "" {
		t.Fatalf("an account without a follow-up was kept, or the body was not cut: %+v", it)
	}

	fields := make([]store.InboxField, maxFields+5)
	for i := range fields {
		fields[i] = store.InboxField{Name: "n", Value: "v"}
	}

	if it, _ := feedbackItem(
		FeedbackPost{Title: "t", Fields: fields},
	); len(
		it.Fields,
	) != maxFields {
		t.Fatalf("fields %d", len(it.Fields))
	}
}
