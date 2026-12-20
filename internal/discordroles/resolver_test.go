package discordroles

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dmikalova/login/internal/store"
)

// fakeDiscord serves the member roles of one user. Off makes every request
// fail.
type fakeDiscord struct {
	roles map[string][]string
	off   atomic.Bool
	calls atomic.Int32
}

func (f *fakeDiscord) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.calls.Add(1)

	if r.Header.Get("Authorization") != "Bot secret" {
		w.WriteHeader(http.StatusUnauthorized)

		return
	}

	if f.off.Load() {
		w.WriteHeader(http.StatusBadGateway)

		return
	}

	switch r.URL.Path {
	case "/users/@me/guilds":
		_ = json.NewEncoder(w).Encode([]Guild{{ID: "2", Name: "b"}, {ID: "1", Name: "A"}})
	case "/guilds/1/roles":
		_ = json.NewEncoder(w).Encode([]Role{
			{ID: "1", Name: "@everyone"}, {ID: "11", Name: "Low", Position: 1},
			{ID: "12", Name: "High", Position: 5}, {ID: "13", Name: "Bot", Managed: true},
		})
	default:
		roles, ok := f.roles[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"code":10007,"message":"Unknown Member"}`)

			return
		}

		_ = json.NewEncoder(w).Encode(map[string]any{"roles": roles})
	}
}

func setup(t *testing.T) (*Resolver, *fakeDiscord, *time.Time, string) {
	t.Helper()

	ctx := context.Background()
	st := store.NewMemory()

	u, _, err := st.CreateUser(ctx, store.User{Name: "ada"},
		store.Identity{Provider: store.ProviderDiscord, Subject: "77"})
	if err != nil {
		t.Fatal(err)
	}

	for _, g := range []store.DiscordGuild{
		{ID: "1", Name: "test", Enabled: true},
		{ID: "2", Name: "KeyChain", Enabled: true},
		{ID: "3", Name: "off", Enabled: false},
	} {
		if err := st.SaveDiscordGuild(ctx, g); err != nil {
			t.Fatal(err)
		}
	}

	for _, l := range []store.DiscordRoleLink{
		{GuildID: "1", DiscordRoleID: "11", Role: "codex-viewer"},
		{GuildID: "2", DiscordRoleID: "21", Role: "codex-judge"},
		// A Discord role may not give an editor role.
		{GuildID: "2", DiscordRoleID: "21", Role: "codex-editor"},
		{GuildID: "3", DiscordRoleID: "31", Role: "codex-proposer"},
	} {
		if err := st.AddDiscordRoleLink(ctx, l); err != nil {
			t.Fatal(err)
		}
	}

	fake := &fakeDiscord{roles: map[string][]string{
		"/guilds/1/members/77": {"11"},
		"/guilds/2/members/77": {"21", "22"},
		"/guilds/3/members/77": {"31"},
	}}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	r := &Resolver{
		API:   &API{Token: "secret", BaseURL: srv.URL},
		Store: st,
		Now:   func() time.Time { return now },
	}

	return r, fake, &now, u.ID
}

func TestResolverRoles(t *testing.T) {
	r, fake, now, user := setup(t)
	ctx := context.Background()

	got, err := r.Roles(ctx, user)
	if err != nil || !slices.Equal(got, []string{"codex-judge", "codex-viewer"}) {
		t.Fatalf("roles: %v %v", got, err)
	}

	calls := fake.calls.Load()
	if _, err := r.Roles(ctx, user); err != nil || fake.calls.Load() != calls {
		t.Fatalf("a fresh member asked Discord again: %d calls, %v", fake.calls.Load()-calls, err)
	}

	fake.off.Store(true)

	*now = now.Add(2 * FreshFor)
	if got, err := r.Roles(ctx, user); err != nil || len(got) != 2 {
		t.Fatalf("stale roles while Discord fails: %v %v", got, err)
	}

	*now = now.Add(StaleFor)
	if got, err := r.Roles(ctx, user); err == nil || len(got) != 0 {
		t.Fatalf("roles after the stale time: %v %v", got, err)
	}
}

func TestResolverNotMember(t *testing.T) {
	r, fake, _, user := setup(t)
	delete(fake.roles, "/guilds/2/members/77")

	got, err := r.Roles(context.Background(), user)
	if err != nil || !slices.Equal(got, []string{"codex-viewer"}) {
		t.Fatalf("roles: %v %v", got, err)
	}

	if got, err := r.Roles(context.Background(), "no-such-user"); err != nil || len(got) != 0 {
		t.Fatalf("roles of a user without identities: %v %v", got, err)
	}
}

func TestResolverOff(t *testing.T) {
	var r *Resolver
	if got, err := r.Roles(context.Background(), "x"); got != nil || err != nil {
		t.Fatalf("nil resolver: %v %v", got, err)
	}

	r = &Resolver{API: &API{}}
	if got, err := r.Roles(context.Background(), "x"); got != nil || err != nil {
		t.Fatalf("no token: %v %v", got, err)
	}
}

func TestAPIGuildsAndRoles(t *testing.T) {
	r, _, _, _ := setup(t)
	ctx := context.Background()

	gs, err := r.API.Guilds(ctx)
	if err != nil || len(gs) != 2 || gs[0].Name != "A" {
		t.Fatalf("guilds: %+v %v", gs, err)
	}

	roles, err := r.API.Roles(ctx, "1")
	if err != nil || len(roles) != 2 || roles[0].Name != "High" {
		t.Fatalf("roles: %+v %v", roles, err)
	}
}
