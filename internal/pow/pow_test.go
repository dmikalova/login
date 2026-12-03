package pow

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/dmikalova/login/internal/seal"
	"github.com/dmikalova/login/internal/store"
)

func checker(t *testing.T, now *time.Time, kek ...string) *Checker {
	t.Helper()

	k := "0123456789abcdef0123456789abcdef"
	if len(kek) > 0 {
		k = kek[0]
	}

	ring, err := seal.New(k)
	if err != nil {
		t.Fatal(err)
	}

	return &Checker{
		Ring:      ring,
		Spent:     store.NewMemory(),
		MaxNumber: 2000,
		Now:       func() time.Time { return *now },
	}
}

func TestSolveAndVerify(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	c := checker(t, &now)

	ch, err := c.New()
	if err != nil {
		t.Fatal(err)
	}

	sol, ok := Solve(ch)
	if !ok {
		t.Fatal("no solution")
	}

	if err := c.Verify(context.Background(), sol); err != nil {
		t.Fatal(err)
	}

	if err := c.Verify(context.Background(), sol); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a solution worked twice: %v", err)
	}
}

func TestRejects(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	c := checker(t, &now)
	ch, _ := c.New()
	sol, _ := Solve(ch)

	raw, _ := base64.StdEncoding.DecodeString(sol)

	var s Solution

	_ = json.Unmarshal(raw, &s)

	encode := func(s Solution) string {
		b, _ := json.Marshal(s)

		return base64.StdEncoding.EncodeToString(b)
	}

	wrongNumber := s
	wrongNumber.Number = (s.Number + 1) % 2000

	forged := s
	forged.Salt = "00?expires=99999999999"
	forged.Challenge = hashHex(forged.Salt, 0)
	forged.Number = 0

	otherKey := checker(t, &now, "another key encryption key, 32 chars")
	foreign, _ := otherKey.New()
	foreignSol, _ := Solve(foreign)

	cases := map[string]string{
		"empty":            "",
		"not base64":       "%%%",
		"wrong number":     encode(wrongNumber),
		"forged signature": encode(forged),
		"other server key": foreignSol,
	}

	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			if err := c.Verify(context.Background(), payload); !errors.Is(err, ErrInvalid) {
				t.Fatalf("err = %v", err)
			}
		})
	}

	now = now.Add(Lifetime + time.Second)
	if err := c.Verify(context.Background(), sol); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expired challenge: %v", err)
	}
}
