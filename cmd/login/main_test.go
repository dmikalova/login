package main

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/dmikalova/login/client"
	"github.com/dmikalova/login/internal/auth"
	"github.com/dmikalova/login/internal/config"
	"github.com/dmikalova/login/internal/oauth"
	"github.com/dmikalova/login/internal/server"
)

func load(t *testing.T) config.Config {
	t.Helper()

	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(`{"DATABASE_URL_TRANSACTION":"postgres://x",
		"KEY_ENCRYPTION_KEY":"`+strings.Repeat("k", 40)+`","SES_ROLE_ARN":"arn:aws:iam::0:role/x",
		"DISCORD_CLIENT_ID":"d","DISCORD_CLIENT_SECRET":"s"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.Load(p)
	if err != nil {
		t.Fatal(err)
	}

	return cfg
}

func TestMklvOffWithoutSettings(t *testing.T) {
	var opts server.Options
	if err := addMklv(load(t), &auth.Service{}, &opts); err != nil || len(opts.Domains) != 0 {
		t.Fatalf("%v %+v", err, opts.Domains)
	}
}

// TestMklvRedirectURI checks that a provider comes back to the login host of
// the domain that started the sign-in.
func TestMklvRedirectURI(t *testing.T) {
	t.Setenv("MKLV_BASE_URL", "https://login.mklv.tech")

	cfg := load(t)

	var opts server.Options
	if err := addMklv(cfg, &auth.Service{}, &opts); err != nil {
		t.Fatal(err)
	}

	d := opts.Domains[0]
	if d.EmailOn || d.Service.Config.Issuer != "https://login.mklv.tech" ||
		d.Service.Config.Audience != "mklv.tech" || d.Service.Config.HashTag == "" {
		t.Errorf("domain %+v, config %+v", d, d.Service.Config)
	}

	if !slices.Equal(d.Service.Config.AdminRoles, client.MklvRoles) {
		t.Errorf("the roles of an admin: %v", d.Service.Config.AdminRoles)
	}

	// A sign-in with no return URL ends on the page with the sign-out.
	for _, raw := range []string{"", "https://keyforge.cards/"} {
		if got := d.Returns.Pick(raw); got != "https://login.mklv.tech/account" {
			t.Errorf("Pick(%q) = %q", raw, got)
		}
	}

	for want, ps := range map[string][]oauth.Provider{
		"https://login.mklv.tech/callback/discord":      d.Providers,
		"https://login.keyforge.cards/callback/discord": providers(cfg, cfg.BaseURL),
	} {
		raw, err := ps[0].AuthURL(context.Background(), "state", "nonce", "verifier", false)
		if err != nil {
			t.Fatal(err)
		}

		u, err := url.Parse(raw)
		if err != nil || u.Query().Get("redirect_uri") != want {
			t.Errorf("redirect URI in %q, want %q", raw, want)
		}
	}

	t.Setenv("MKLV_MAIL_FROM", "mklv.tech <login@mail.mklv.tech>")

	opts = server.Options{}
	if err := addMklv(load(t), &auth.Service{}, &opts); err != nil || !opts.Domains[0].EmailOn {
		t.Errorf("email with a sender: %v", err)
	}
}

// TestMklvHubLink checks that the menu of login.mklv.tech links to the hub only
// while the hub is on.
func TestMklvHubLink(t *testing.T) {
	t.Setenv("MKLV_BASE_URL", "https://login.mklv.tech")

	for host, want := range map[string]string{
		"": "", "admin.mklv.tech": "https://admin.mklv.tech/",
	} {
		t.Setenv("MKLV_ADMIN_HOST", host)

		var opts server.Options
		if err := addMklv(load(t), &auth.Service{}, &opts); err != nil {
			t.Fatal(err)
		}

		d := opts.Domains[0]
		if got := d.Brand.Site.Account.Admin; got != want || d.AdminHost != host {
			t.Errorf("%q: link %q, hub %q", host, got, d.AdminHost)
		}
	}
}
