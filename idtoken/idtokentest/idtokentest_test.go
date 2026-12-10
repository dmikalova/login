package idtokentest_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/dmikalova/login/idtoken"
	"github.com/dmikalova/login/idtoken/idtokentest"
)

// TestIssuer checks that a Verifier with the Issuer keys takes its tokens.
func TestIssuer(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	iss, err := idtokentest.New()
	if err != nil {
		t.Fatal(err)
	}

	v := &idtoken.Verifier{
		Audience: "https://decks.keyforge.cards",
		Allowed:  []string{"login-run@example.iam.gserviceaccount.com"},
		Keys:     iss.Keys(),
		Now:      func() time.Time { return now },
	}

	check := func(email string) error {
		tok, err := iss.Token(v.Audience, email, now)
		if err != nil {
			t.Fatal(err)
		}

		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		_, err = v.Check(context.Background(), r)

		return err
	}

	if err := check("login-run@example.iam.gserviceaccount.com"); err != nil {
		t.Fatalf("good token: %v", err)
	}

	if err := check(
		"other@example.iam.gserviceaccount.com",
	); !errors.Is(
		err,
		idtoken.ErrNotAllowed,
	) {
		t.Fatalf("other account: %v", err)
	}
}
