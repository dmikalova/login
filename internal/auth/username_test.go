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

func TestUsernameBase(t *testing.T) {
	for in, want := range map[string]string{
		"Ada Lovelace":                 "AdaLovelace",
		"Đặng Thị Ánh":                 "DangThiAnh",
		"Ödön-Ürge":                    "OdonUrge",
		"Łukasz Strauß Øster":          "LukaszStraussOster",
		"Bartholomew Montgomery Smith": "BartholomewMontgomer",
		"李":                            fallbackUsername,
		"":                             fallbackUsername,
		"Admin":                        fallbackUsername,
	} {
		if got := UsernameBase(in); got != want {
			t.Errorf("UsernameBase(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSignUpGetsUsername(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	var got []string

	for i, name := range []string{"Ada Lovelace", "Ada Lovelace", "", ""} {
		u, err := f.svc.SignIn(ctx, External{
			Provider: store.ProviderGoogle, Subject: string(rune('a' + i)), Name: name,
		})
		if err != nil {
			t.Fatal(err)
		}

		if u.Name != u.Username {
			t.Errorf("name %q is not the user name %q", u.Name, u.Username)
		}

		got = append(got, u.Username)
	}

	want := []string{"AdaLovelace", "AdaLovelace2", "player1", "player2"}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("user names %v, want %v", got, want)

			break
		}
	}
}

func TestMergeNames(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	for i, u := range []store.User{
		{Name: "Ada Lovelace", Username: "ada"},
		{Name: "Ada Lovelace"},
		{Name: "AdaLovelace"},
	} {
		u.CreatedAt = t0.Add(time.Duration(i) * time.Minute)
		if _, _, err := f.svc.Store.CreateUser(ctx, u, store.Identity{
			Provider: store.ProviderGoogle, Subject: string(rune('a' + i)),
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Only the users without a user name get one: the name is the user name.
	n, err := f.svc.MergeNames(ctx)
	if err != nil || n != 2 {
		t.Fatalf("merged %d, %v", n, err)
	}

	if left, _ := f.svc.Store.UsersToRename(ctx); len(left) != 0 {
		t.Errorf("users left to rename: %+v", left)
	}

	if n, _ := f.svc.MergeNames(ctx); n != 0 {
		t.Errorf("a second merge renamed %d users", n)
	}
}
