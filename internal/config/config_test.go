package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/dmikalova/login/internal/sitedata"
)

func write(t *testing.T, body string) string {
	t.Helper()

	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	return p
}

func TestLoadMinimal(t *testing.T) {
	// The secrets of the old Deno service: the new service must start.
	cfg, err := Load(
		write(
			t,
			`{"DATABASE_URL_TRANSACTION":"postgres://x","GOOGLE_CLIENT_ID":"id","SUPABASE_URL":"https://x"}`,
		),
	)
	if err != nil {
		t.Fatal(err)
	}

	if cfg.SignInReady() || cfg.GoogleReady() || cfg.DiscordReady() || cfg.EmailReady() {
		t.Fatal("a provider is on without its secrets")
	}

	if len(cfg.Missing()) != 10 || cfg.BaseURL != DefaultBaseURL ||
		cfg.CookieDomain != "keyforge.cards" {
		t.Fatalf("cfg %+v", cfg)
	}
}

func TestLoadFull(t *testing.T) {
	t.Setenv("INBOX_SENDERS", "Site-Run@example.iam.gserviceaccount.com, other@example.com")
	t.Setenv(
		"ACCOUNT_DATA_SITES",
		" Decks=https://decks.keyforge.cards/, games=http://localhost:8081",
	)

	kek := strings.Repeat("k", 40)
	cfg, err := Load(
		write(t, `{"DATABASE_URL_TRANSACTION":"postgres://x","KEY_ENCRYPTION_KEY":"`+kek+`",
		"GOOGLE_CLIENT_ID":"g","GOOGLE_CLIENT_SECRET":"gs","DISCORD_CLIENT_ID":"d","DISCORD_CLIENT_SECRET":"ds","DISCORD_BOT_TOKEN":"bt",
		"SES_ROLE_ARN":"arn:aws:iam::000000000000:role/login-ses","ADMIN_USER_IDS":"AAAA, bbbb",
		"SNS_TOPIC_ARNS":"arn:aws:sns:us-west-2:000000000000:Support-Inbox","INBOX_WEBHOOK_URL":"https://discord.example/w"}`),
	)
	if err != nil {
		t.Fatal(err)
	}

	if !cfg.GoogleReady() || !cfg.DiscordReady() || !cfg.EmailReady() || len(cfg.Missing()) != 0 {
		t.Fatalf("cfg %+v", cfg)
	}

	if !cfg.InboxReady() ||
		cfg.SNSTopicARNs[0] != "arn:aws:sns:us-west-2:000000000000:Support-Inbox" {
		t.Fatalf("the topic ARN must keep its case: %v", cfg.SNSTopicARNs)
	}

	if len(cfg.Admins) != 2 || cfg.Admins[0] != "aaaa" {
		t.Fatalf("admins %v", cfg.Admins)
	}

	if !cfg.FeedbackReady() || len(cfg.InboxSenders) != 2 ||
		cfg.InboxSenders[0] != "site-run@example.iam.gserviceaccount.com" {
		t.Fatalf("inbox senders %v", cfg.InboxSenders)
	}

	want := []sitedata.Site{
		{Name: "decks", Origin: "https://decks.keyforge.cards"},
		{Name: "games", Origin: "http://localhost:8081"},
	}
	if !slices.Equal(cfg.DataSites, want) {
		t.Fatalf("data sites %v", cfg.DataSites)
	}
}

func TestLoadErrors(t *testing.T) {
	if _, err := Load(write(t, `{}`)); err == nil {
		t.Fatal("no database URL accepted")
	}

	if _, err := Load(write(t, `not json`)); err == nil {
		t.Fatal("bad JSON accepted")
	}

	for _, bad := range []string{"decks", "decks=ftp://x", "=https://x", "a=https://x/path", "a=https://x,a=https://y"} {
		t.Setenv("ACCOUNT_DATA_SITES", bad)

		if _, err := Load(write(t, `{"DATABASE_URL_TRANSACTION":"x"}`)); err == nil {
			t.Fatalf("data sites %q accepted", bad)
		}
	}

	t.Setenv("ACCOUNT_DATA_SITES", "")

	t.Setenv("BASE_URL", "http://login.keyforge.cards")

	if _, err := Load(write(t, `{"DATABASE_URL_TRANSACTION":"x"}`)); err == nil {
		t.Fatal("http base URL accepted outside dev")
	}

	t.Setenv("DEV", "true")

	cfg, err := Load(write(t, `{"DATABASE_URL_TRANSACTION":"x"}`))
	if err != nil || cfg.CookieDomain != "" {
		t.Fatalf("dev: %v %+v", err, cfg)
	}
}
