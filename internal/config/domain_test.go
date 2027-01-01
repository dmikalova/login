package config

import (
	"slices"
	"strings"
	"testing"
)

var minimal = `{"DATABASE_URL_TRANSACTION":"postgres://x","SES_ROLE_ARN":"arn",` +
	`"KEY_ENCRYPTION_KEY":"` + strings.Repeat("k", 40) + `"}`

func TestMklvOffByDefault(t *testing.T) {
	cfg, err := Load(write(t, minimal))
	if err != nil || cfg.Mklv != nil || cfg.MklvEmailReady() {
		t.Fatalf("%v %+v", err, cfg.Mklv)
	}
}

func TestMklvOn(t *testing.T) {
	t.Setenv("MKLV_BASE_URL", "https://login.mklv.tech/")

	cfg, err := Load(write(t, minimal))
	if err != nil {
		t.Fatal(err)
	}

	if d := cfg.Mklv; d == nil || d.BaseURL != "https://login.mklv.tech" ||
		d.CookieDomain != "mklv.tech" || !slices.Contains(d.ReturnHosts, "tasks.mklv.tech") {
		t.Fatalf("domain %+v", d)
	}

	if cfg.BaseURL != DefaultBaseURL || cfg.CookieDomain != DefaultCookieDomain ||
		!slices.Equal(cfg.ReturnHosts, DefaultReturnHosts) {
		t.Errorf("keyforge.cards changed: %+v", cfg)
	}

	// The email stays off until the domain has its own sender.
	if !cfg.EmailReady() || cfg.MklvEmailReady() ||
		!slices.ContainsFunc(cfg.Missing(), func(s string) bool {
			return strings.HasPrefix(s, "MKLV_MAIL_FROM")
		}) {
		t.Errorf("email: %v", cfg.Missing())
	}

	t.Setenv("MKLV_MAIL_FROM", "mklv.tech <login@mail.mklv.tech>")

	if cfg, err = Load(write(t, minimal)); err != nil || !cfg.MklvEmailReady() {
		t.Errorf("email with a sender: %v", err)
	}
}

func TestMklvBaseURLErrors(t *testing.T) {
	for _, bad := range []string{
		"http://login.mklv.tech", "https://login.mklv.tech/x", "login.mklv.tech",
		"https://login.keyforge.cards", "https://admin.keyforge.cards", "https://evil.example",
		"https://login.mklv.tech:8443",
	} {
		t.Setenv("MKLV_BASE_URL", bad)

		if _, err := Load(write(t, minimal)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestMklvDev(t *testing.T) {
	t.Setenv("DEV", "true")
	t.Setenv("BASE_URL", "http://localhost:8080")
	t.Setenv("MKLV_BASE_URL", "http://mklv.localhost:8080")

	cfg, err := Load(write(t, minimal))
	if err != nil || cfg.Mklv.CookieDomain != "" {
		t.Fatalf("dev: %v", err)
	}

	// Without a cookie domain, the two hosts must be different.
	t.Setenv("MKLV_BASE_URL", "http://localhost:8081")

	if _, err := Load(write(t, minimal)); err == nil {
		t.Error("the same host accepted")
	}
}

// TestReturnHostsDisjoint checks that no host gets a sign-in of both
// domains.
func TestReturnHostsDisjoint(t *testing.T) {
	for _, h := range MklvReturnHosts {
		if h != "mklv.tech" && !strings.HasSuffix(h, ".mklv.tech") {
			t.Errorf("%s is not on mklv.tech", h)
		}

		if slices.Contains(DefaultReturnHosts, h) {
			t.Errorf("%s is in both lists", h)
		}
	}
}
