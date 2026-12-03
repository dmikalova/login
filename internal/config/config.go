// Package config loads the runtime settings of the login service.
//
// Cloud Run mounts every secret as one JSON object at /secrets/config.json
// (the cloud-run-app module). The settings that are not secret come from
// the environment. A missing provider secret turns that provider off; it is
// never an error, so the service starts before the secrets exist.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// DefaultSecretsPath is where the cloud-run-app module mounts the config.
const DefaultSecretsPath = "/secrets/config.json"

// The production defaults.
const (
	DefaultBaseURL      = "https://login.keyforge.cards"
	DefaultAdminHost    = "admin.keyforge.cards"
	DefaultCookieDomain = "keyforge.cards"
	DefaultSESRegion    = "us-west-2"
	DefaultMailFrom     = "keyforge.cards <login@mail.keyforge.cards>"
	DefaultSESConfigSet = "login"
)

// DefaultReturnHosts are the hosts that a return URL may name. The match is
// exact: no wildcard.
var DefaultReturnHosts = []string{
	"keyforge.cards",
	"amasser.keyforge.cards",
	"gallery.keyforge.cards",
	"decks.keyforge.cards",
	"keyfordle.keyforge.cards",
	"chains.keyforge.cards",
	"bingo.keyforge.cards",
	"learn.keyforge.cards",
	"login.keyforge.cards",
	"admin.keyforge.cards",
}

// Config is the resolved runtime configuration.
type Config struct {
	DatabaseURL string
	// KEK seals the signing keys and the sign-in flow cookie. Without it,
	// sign-in is off.
	KEK string

	GoogleClientID      string
	GoogleClientSecret  string
	DiscordClientID     string
	DiscordClientSecret string

	SESAccessKeyID     string
	SESSecretAccessKey string
	SESRegion          string
	SESConfigSet       string
	MailFrom           string

	Admins []string

	BaseURL      string
	AdminHost    string
	CookieDomain string
	ReturnHosts  []string
	DatasetURL   string
	Port         string
	Version      string
	// Dev allows http://localhost return URLs and origins, and sets the
	// cookies without a domain.
	Dev bool
}

type secrets struct {
	DatabaseURLTransaction string `json:"DATABASE_URL_TRANSACTION"`
	KEK                    string `json:"KEY_ENCRYPTION_KEY"`
	GoogleClientID         string `json:"GOOGLE_CLIENT_ID"`
	GoogleClientSecret     string `json:"GOOGLE_CLIENT_SECRET"`
	DiscordClientID        string `json:"DISCORD_CLIENT_ID"`
	DiscordClientSecret    string `json:"DISCORD_CLIENT_SECRET"`
	SESAccessKeyID         string `json:"SES_ACCESS_KEY_ID"`
	SESSecretAccessKey     string `json:"SES_SECRET_ACCESS_KEY"`
	AdminUserIDs           string `json:"ADMIN_USER_IDS"`
}

// Load reads the mounted secret and the environment, then validates both.
func Load(path string) (Config, error) {
	if path == "" {
		path = DefaultSecretsPath
	}

	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return Config{}, fmt.Errorf("open the secrets directory of %s: %w", path, err)
	}
	defer func() { _ = root.Close() }()

	raw, err := root.ReadFile(filepath.Base(path))
	if err != nil {
		return Config{}, fmt.Errorf("read the secrets file %s: %w", path, err)
	}

	var s secrets
	if err := json.Unmarshal(raw, &s); err != nil {
		return Config{}, errors.New("parse the secrets file: it is not a JSON object of strings")
	}

	cfg := Config{
		DatabaseURL:         s.DatabaseURLTransaction,
		KEK:                 strings.TrimSpace(s.KEK),
		GoogleClientID:      strings.TrimSpace(s.GoogleClientID),
		GoogleClientSecret:  strings.TrimSpace(s.GoogleClientSecret),
		DiscordClientID:     strings.TrimSpace(s.DiscordClientID),
		DiscordClientSecret: strings.TrimSpace(s.DiscordClientSecret),
		SESAccessKeyID:      strings.TrimSpace(s.SESAccessKeyID),
		SESSecretAccessKey:  strings.TrimSpace(s.SESSecretAccessKey),
		Admins:              splitList(s.AdminUserIDs),
		SESRegion:           env("SES_REGION", DefaultSESRegion),
		SESConfigSet:        env("SES_CONFIGURATION_SET", DefaultSESConfigSet),
		MailFrom:            env("MAIL_FROM", DefaultMailFrom),
		BaseURL:             strings.TrimRight(env("BASE_URL", DefaultBaseURL), "/"),
		AdminHost:           env("ADMIN_HOST", DefaultAdminHost),
		CookieDomain:        env("COOKIE_DOMAIN", DefaultCookieDomain),
		ReturnHosts: slices.Concat(
			DefaultReturnHosts,
			splitList(os.Getenv("RETURN_HOSTS")),
		),
		DatasetURL: os.Getenv("DATASET_URL"),
		Port:       env("PORT", "8080"),
		Version:    env("K_REVISION", "dev"),
		Dev:        os.Getenv("DEV") == "true",
	}

	if cfg.Dev {
		cfg.CookieDomain = ""
	}

	return cfg, cfg.validate()
}

func env(name, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}

	return fallback
}

func splitList(s string) []string {
	var out []string

	for f := range strings.FieldsFuncSeq(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
		out = append(out, strings.ToLower(f))
	}

	return out
}

func (c Config) validate() error {
	if strings.TrimSpace(c.DatabaseURL) == "" {
		return errors.New("DATABASE_URL_TRANSACTION is empty")
	}

	u, err := url.Parse(c.BaseURL)
	if err != nil || u.Host == "" || u.Path != "" ||
		(u.Scheme != "https" && (!c.Dev || u.Scheme != "http")) {
		return errors.New("BASE_URL is not an https origin")
	}

	return nil
}

// SignInReady reports whether sign-in can work: it needs the KEK.
func (c Config) SignInReady() bool { return len(c.KEK) >= 32 }

// GoogleReady reports whether Google sign-in is configured.
func (c Config) GoogleReady() bool {
	return c.SignInReady() && c.GoogleClientID != "" && c.GoogleClientSecret != ""
}

// DiscordReady reports whether Discord sign-in is configured.
func (c Config) DiscordReady() bool {
	return c.SignInReady() && c.DiscordClientID != "" && c.DiscordClientSecret != ""
}

// EmailReady reports whether email sign-in is configured.
func (c Config) EmailReady() bool {
	return c.SignInReady() && c.SESAccessKeyID != "" && c.SESSecretAccessKey != ""
}

// Missing lists what each off provider needs, for the start-up warnings.
// It names config keys only, never values.
func (c Config) Missing() []string {
	var out []string

	if !c.SignInReady() {
		out = append(out, "KEY_ENCRYPTION_KEY (32+ characters): all sign-in is off")
	}

	if !c.GoogleReady() {
		out = append(out, "GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET: Google sign-in is off")
	}

	if !c.DiscordReady() {
		out = append(out, "DISCORD_CLIENT_ID and DISCORD_CLIENT_SECRET: Discord sign-in is off")
	}

	if !c.EmailReady() {
		out = append(out, "SES_ACCESS_KEY_ID and SES_SECRET_ACCESS_KEY: email sign-in is off")
	}

	if len(c.Admins) == 0 {
		out = append(out, "ADMIN_USER_IDS: the admin hub has no admin")
	}

	return out
}
