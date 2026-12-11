package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dmikalova/login/client"
	"github.com/dmikalova/login/internal/store"
)

func TestCheckUsername(t *testing.T) {
	for in, want := range map[string]error{
		"Ada":                    nil,
		" ada_lovelace-1 ":       nil,
		"ab":                     ErrBadUsername,
		"a234567890123456789012": ErrBadUsername,
		"-ada":                   ErrBadUsername,
		"ada lovelace":           ErrBadUsername,
		"ädä":                    ErrBadUsername,
		"Admin":                  ErrReservedUsername,
		"key_forge":              ErrReservedUsername,
		"Sign-In":                ErrReservedUsername,
	} {
		if _, err := CheckUsername(in); !errors.Is(err, want) {
			t.Errorf("CheckUsername(%q) = %v, want %v", in, err, want)
		}
	}
}

func TestSetUsername(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	ada, _ := f.svc.SignIn(ctx, External{Provider: store.ProviderGoogle, Subject: "a"})
	bob, _ := f.svc.SignIn(ctx, External{Provider: store.ProviderGoogle, Subject: "b"})

	if u, err := f.svc.SetUsername(ctx, ada.ID, " AdaL "); err != nil || u.Username != "AdaL" {
		t.Fatalf("set: %q %v", u.Username, err)
	}

	if _, err := f.svc.SetUsername(ctx, bob.ID, "adal"); !errors.Is(err, ErrUsernameTaken) {
		t.Errorf("another case of a taken name: %v", err)
	}

	if u, err := f.svc.SetUsername(ctx, ada.ID, "adal"); err != nil || u.Username != "adal" {
		t.Errorf("a new case of the own name: %q %v", u.Username, err)
	}

	tok, err := f.svc.NewSession(ctx, ada.ID, store.ProviderGoogle)
	if err != nil {
		t.Fatal(err)
	}

	v := &client.Verifier{
		Keys:     f.keys,
		Issuer:   client.DefaultLoginURL,
		Audience: client.DefaultAudience,
		Now:      func() time.Time { return *f.now },
	}

	c, err := v.Verify(ctx, tok.Access)
	if err != nil || c.Username != "adal" {
		t.Errorf("the token has the user name %q, %v", c.Username, err)
	}
}
