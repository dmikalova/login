package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"

	"github.com/dmikalova/login/client"
	"github.com/dmikalova/login/internal/discordroles"
	"github.com/dmikalova/login/internal/store"
)

// fakeBot is the Discord API of a bot in one server, with one member.
func fakeBot(t *testing.T) *discordroles.API {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/users/@me/guilds":
			_ = json.NewEncoder(w).Encode([]discordroles.Guild{{ID: "500", Name: "KeyChain"}})
		case "/guilds/500/roles":
			_ = json.NewEncoder(w).Encode([]discordroles.Role{
				{ID: "500", Name: "@everyone"}, {ID: "21", Name: "Judges", Position: 2},
			})
		case "/guilds/500/members/77":
			_ = json.NewEncoder(w).Encode(map[string]any{"roles": []string{"21"}})
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"code":10007}`)
		}
	}))
	t.Cleanup(srv.Close)

	return &discordroles.API{Token: "bot", BaseURL: srv.URL}
}

func TestAdminDiscordSync(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	bot := fakeBot(t)
	h.srv.o.DiscordBot = bot
	h.srv.o.ServiceSecret = "s3cret"
	h.srv.svc.Discord = &discordroles.Resolver{API: bot, Store: h.store, Now: h.srv.svc.Now}

	admin := h.browser(t)
	admin.signIn("https://keyforge.cards/")
	h.srv.svc.Config.Admins = []string{admin.subject()}
	admin.signIn("https://keyforge.cards/")

	h.google.ext.Subject, h.google.ext.Email = "g-2", "bob@example.com"
	bob := h.browser(t)
	bob.signIn("https://keyforge.cards/")
	id := bob.subject()

	if _, err := h.store.AddIdentity(ctx, store.Identity{
		UserID: id, Provider: store.ProviderDiscord, Subject: "77",
	}); err != nil {
		t.Fatal(err)
	}

	post := func(path string, form url.Values, want int) {
		t.Helper()

		if w := adminRequest(admin, path, http.MethodPost, form); w.Code != want {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
	}

	post("/discord", url.Values{"guild_id": {"999"}}, http.StatusBadRequest)
	post("/discord", url.Values{"guild_id": {"500"}}, http.StatusSeeOther)
	post(
		"/discord/500/links",
		url.Values{
			"discord_role_id": {"21"},
			"role":            {client.RoleCodexEditor},
		},
		http.StatusBadRequest,
	)
	post(
		"/discord/500/links",
		url.Values{
			"discord_role_id": {"99"},
			"role":            {client.RoleCodexJudge},
		},
		http.StatusBadRequest,
	)
	post("/discord/500/links",
		url.Values{"discord_role_id": {"21"}, "role": {client.RoleCodexJudge}}, http.StatusSeeOther)
	post("/discord/600/enable", url.Values{"enabled": {"false"}}, http.StatusNotFound)

	w := adminRequest(admin, "/roles", http.MethodGet, nil)
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte("@Judges")) {
		t.Fatalf("roles page: %d", w.Code)
	}

	user := func() client.ServiceUser {
		t.Helper()

		r := httptest.NewRequest(http.MethodGet, base+client.ServiceUserPath+id, nil)
		r.Header.Set("Authorization", "Bearer s3cret")

		w := httptest.NewRecorder()
		h.srv.Handler().ServeHTTP(w, r)

		var u client.ServiceUser
		if err := json.Unmarshal(w.Body.Bytes(), &u); err != nil || w.Code != http.StatusOK {
			t.Fatalf("service user: %d %v", w.Code, err)
		}

		return u
	}

	if u := user(); !slices.Equal(u.Roles, []string{client.RoleCodexJudge}) || u.DiscordID != "77" {
		t.Fatalf("service user with the Discord role: %+v", u)
	}

	bob.signIn("https://keyforge.cards/")

	c, err := h.srv.verifier.Verify(ctx, bob.cookies[client.CookieName])
	if err != nil || !slices.Equal(c.Roles, []string{client.RoleCodexJudge}) {
		t.Fatalf("token roles = %v, %v", c, err)
	}

	stored, err := h.store.User(ctx, id)
	if err != nil || len(stored.Roles) != 0 {
		t.Fatalf("the Discord role must not be stored: %v %v", stored.Roles, err)
	}

	post("/discord/500/enable", url.Values{"enabled": {"false"}}, http.StatusSeeOther)

	if u := user(); len(u.Roles) != 0 {
		t.Fatalf("roles of a server that is off: %v", u.Roles)
	}

	post("/discord/500/links/delete",
		url.Values{"discord_role_id": {"21"}, "role": {client.RoleCodexJudge}}, http.StatusSeeOther)
	post("/discord/500/delete", nil, http.StatusSeeOther)

	if gs, _ := h.store.DiscordGuilds(ctx); len(gs) != 0 {
		t.Fatalf("guilds after the delete: %+v", gs)
	}

	audit, err := h.store.RecentAudit(ctx, 50)
	if err != nil || !slices.ContainsFunc(audit, func(e store.AuditEntry) bool {
		return e.Action == "admin.discord_link_add" && e.Detail["role"] == client.RoleCodexJudge
	}) {
		t.Fatalf("audit: %+v %v", audit, err)
	}
}

func TestClientUserByID(t *testing.T) {
	h := newHarness(t)
	h.srv.o.ServiceSecret = "s3cret"

	srv := httptest.NewServer(h.srv.Handler())
	t.Cleanup(srv.Close)

	c := client.New(client.Config{LoginURL: srv.URL, Keys: client.StaticKeys{}})

	if _, err := c.UserByID(
		context.Background(),
		"s3cret",
		store.NewID(),
	); !errors.Is(
		err,
		client.ErrNoUser,
	) {
		t.Fatalf("unknown user: %v", err)
	}
}
