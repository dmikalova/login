package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dmikalova/login/client"
	"github.com/dmikalova/login/internal/store"
)

func TestServiceDiscord(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	u, _, err := h.store.CreateUser(ctx, store.User{Name: "Judge", Username: "judge"},
		store.Identity{Provider: store.ProviderDiscord, Subject: "d-1", Name: "Judge"})
	if err != nil {
		t.Fatal(err)
	}

	if err := h.store.SetRoles(ctx, u.ID, []string{client.RoleRulingsJudge}); err != nil {
		t.Fatal(err)
	}

	get := func(id, auth string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, base+client.ServiceDiscordPath+id, nil)
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}

		w := httptest.NewRecorder()
		h.srv.Handler().ServeHTTP(w, r)

		return w
	}

	if w := get("d-1", "Bearer s3cret"); w.Code != http.StatusServiceUnavailable {
		t.Errorf("without a secret: %d", w.Code)
	}

	h.srv.o.ServiceSecret = "s3cret"

	for _, bad := range []string{"", "Bearer nope", "s3cret"} {
		if w := get("d-1", bad); w.Code != http.StatusUnauthorized {
			t.Errorf("auth %q: %d", bad, w.Code)
		}
	}

	if w := get("d-2", "Bearer s3cret"); w.Code != http.StatusNotFound {
		t.Errorf("unknown account: %d", w.Code)
	}

	// A Google subject with the same ID is not a Discord account.
	if w := get("g-1", "Bearer s3cret"); w.Code != http.StatusNotFound {
		t.Errorf("a Google subject: %d", w.Code)
	}

	w := get("d-1", "Bearer s3cret")

	var got client.ServiceUser
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusOK ||
		got.ID != u.ID || got.Username != "judge" || !got.HasRole(client.RoleRulingsJudge) ||
		got.Admin || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("user %d %+v, %v", w.Code, got, err)
	}
}

func TestClientDiscordUser(t *testing.T) {
	h := newHarness(t)
	h.srv.o.ServiceSecret = "s3cret"
	ctx := context.Background()

	if _, _, err := h.store.CreateUser(ctx, store.User{Name: "Ed"},
		store.Identity{Provider: store.ProviderDiscord, Subject: "d-9"}); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(h.srv.Handler())
	t.Cleanup(srv.Close)

	c := client.New(client.Config{LoginURL: srv.URL, Keys: client.StaticKeys{}})

	u, err := c.DiscordUser(ctx, "s3cret", "d-9")
	if err != nil || u.Name != "Ed" {
		t.Fatalf("user %+v, %v", u, err)
	}

	if _, err := c.DiscordUser(ctx, "s3cret", "d-0"); !errors.Is(err, client.ErrNoUser) {
		t.Errorf("unknown account: %v", err)
	}

	if _, err := c.DiscordUser(ctx, "wrong", "d-9"); err == nil {
		t.Error("a wrong secret worked")
	}
}
