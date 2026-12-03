package server

import "testing"

func TestReturns(t *testing.T) {
	p := Returns{
		Hosts:   []string{"keyforge.cards", "chains.keyforge.cards"},
		Default: "https://keyforge.cards/",
	}

	good := map[string]string{
		"https://keyforge.cards":                     "https://keyforge.cards/",
		"https://chains.keyforge.cards/d/2026-12-01": "https://chains.keyforge.cards/d/2026-12-01",
		"https://chains.keyforge.cards/?a=1#x":       "https://chains.keyforge.cards/?a=1#x",
	}

	for in, want := range good {
		if got, ok := p.Check(in); !ok || got != want {
			t.Errorf("Check(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}

	// Open-redirect attempts.
	bad := []string{
		"",
		"/relative",
		"//evil.example/",
		"https://evil.example/",
		"https://keyforge.cards.evil.example/",
		"https://evilkeyforge.cards/",
		"https://bingo.keyforge.cards/",
		"http://keyforge.cards/",
		"https://keyforge.cards:8443/",
		"https://user@keyforge.cards/",
		"https://keyforge.cards@evil.example/",
		"https:\\\\evil.example",
		"https://evil.example\\@keyforge.cards/",
		"javascript:alert(1)",
		"data:text/html,x",
		"https://keyforge.cards/\r\nLocation: https://evil.example",
		"http://localhost:8080/",
		"https://KEYFORGE.cards/",
	}

	for _, in := range bad {
		if got, ok := p.Check(in); ok {
			t.Errorf("Check(%q) passed as %q", in, got)
		}
	}

	if p.Pick("https://evil.example/") != "https://keyforge.cards/" {
		t.Fatal("Pick must fall back to the default")
	}

	dev := Returns{Dev: true}
	if _, ok := dev.Check("http://localhost:8080/x"); !ok {
		t.Fatal("dev localhost")
	}

	if _, ok := dev.Check("http://localhost.evil.example/"); ok {
		t.Fatal("dev lookalike passed")
	}
}
