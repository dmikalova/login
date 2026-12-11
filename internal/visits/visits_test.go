package visits

import (
	"bytes"
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/dmikalova/login/internal/store"
)

var t0 = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

const chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
	"(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"

func TestKeys(t *testing.T) {
	now := t0
	st := store.NewMemory()
	k := &Keys{Store: st, Now: func() time.Time { return now }}
	ctx := context.Background()

	a1, _ := k.For(ctx, "", "203.0.113.1", chrome)
	a2, _ := k.For(ctx, "", "203.0.113.1", chrome)
	other, _ := k.For(ctx, "", "203.0.113.2", chrome)

	if !bytes.Equal(a1.Key, a2.Key) || bytes.Equal(a1.Key, other.Key) {
		t.Fatal("the anonymous key must depend on the IP address only within a day")
	}

	if a1.Fold != nil || a1.SignedIn {
		t.Fatalf("anonymous visitor: %+v", a1)
	}

	u, _ := k.For(ctx, "user-1", "203.0.113.1", chrome)
	if !u.SignedIn || !bytes.Equal(u.Fold, a1.Key) || bytes.Equal(u.Key, a1.Key) {
		t.Fatalf("signed-in visitor: %+v", u)
	}

	// A user on another device has the same key on the same day.
	u2, _ := k.For(ctx, "user-1", "198.51.100.7", "Mozilla/5.0 (iPhone)")
	if !bytes.Equal(u.Key, u2.Key) {
		t.Fatal("the account key must not depend on the device")
	}

	// The next day has another salt, so the keys change.
	now = t0.Add(24 * time.Hour)

	next, _ := k.For(ctx, "", "203.0.113.1", chrome)
	if bytes.Equal(next.Key, a1.Key) || !next.Day.Equal(store.Day(now)) {
		t.Fatal("the key must change with the day")
	}
}

func TestIsBot(t *testing.T) {
	for ua, want := range map[string]bool{
		chrome: false,
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 " +
			"(KHTML, like Gecko) Version/27.2 Mobile/15E148 Safari/604.1": false,
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 " +
			"(KHTML, like Gecko) HeadlessChrome/158.0.0.0 Safari/537.36": true,
		"Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)": true,
		"Mozilla/5.0 (Linux; Android 11; moto g power (2022)) AppleWebKit/537.36 " +
			"(KHTML, like Gecko) Chrome/136.0.0.0 Mobile Safari/537.36 Chrome-Lighthouse": true,
		"curl/8.7.1": true,
		"":           true,
	} {
		if got := IsBot(ua); got != want {
			t.Errorf("IsBot(%q) = %v", ua, got)
		}
	}
}

func TestPath(t *testing.T) {
	for raw, want := range map[string]string{
		"/":                    "/",
		"/card/troll?x=1#top":  "/card/troll",
		"/results/":            "/results",
		"https://evil.example": "",
		"//evil.example/":      "",
		"/a\nb":                "",
	} {
		got, ok := Path(raw)
		if got != want || ok != (want != "") {
			t.Errorf("Path(%q) = %q, %v", raw, got, ok)
		}
	}
}

func TestReport(t *testing.T) {
	d1, d2 := store.Day(t0), store.Day(t0.Add(24*time.Hour))
	g, c := "gallery.keyforge.cards", "chains.keyforge.cards"
	rows := []store.PageView{
		{Day: d1, Visitor: []byte("a"), Site: g, Path: "/", Views: 2},
		{Day: d1, Visitor: []byte("a"), Site: g, Path: "/card/troll", Views: 1},
		{Day: d1, Visitor: []byte("a"), Site: c, Path: "/", Views: 1},
		{Day: d1, Visitor: []byte("b"), Site: g, Path: "/", Views: 1, SignedIn: true},
		{Day: d2, Visitor: []byte("c"), Site: c, Path: "/", Views: 4},
	}

	rep := NewReport(rows, 2, 10)

	if len(rep.Days) != 2 || !rep.Days[0].Day.Equal(d2) {
		t.Fatalf("days %+v", rep.Days)
	}

	day1 := rep.Days[1]
	if day1.Visitors != 2 || day1.SignedIn != 1 || day1.Views != 5 || one(day1.Pages) != "2.0" {
		t.Fatalf("day 1 %+v", day1)
	}

	if rep.Sites[0].Site != c && rep.Sites[0].Site != g {
		t.Fatalf("sites %+v", rep.Sites)
	}

	for _, s := range rep.Sites {
		if s.VisitorDays != 2 || one(s.PerDay) != "1.0" {
			t.Fatalf("site %+v", s)
		}
	}

	if top := rep.Pages[0]; top.Path != "/" || top.VisitorDays != 2 {
		t.Fatalf("top page %+v", top)
	}

	counts := map[string]int{}
	for _, b := range rep.Depth {
		counts[b.Label] = b.Count
	}

	if counts["1 page"] != 2 || counts["3–5 pages"] != 1 {
		t.Fatalf("depth %+v", rep.Depth)
	}
}

// one formats a mean the way the Traffic page does.
func one(f float64) string { return strconv.FormatFloat(f, 'f', 1, 64) }

// TestReportNotFound checks that a 404 is not a page view: the report lists
// it apart and leaves it out of the visitors, the views and the pages.
func TestReportNotFound(t *testing.T) {
	d := store.Day(t0)
	g := "gallery.keyforge.cards"
	rows := []store.PageView{
		{Day: d, Visitor: []byte("a"), Site: g, Path: "/", Views: 1},
		{Day: d, Visitor: []byte("a"), Site: g, Path: "/wp-login.php", Views: 2, NotFound: true},
		{Day: d, Visitor: []byte("b"), Site: g, Path: "/wp-login.php", Views: 1, NotFound: true},
	}

	rep := NewReport(rows, 1, 10)

	if len(rep.Days) != 1 || rep.Days[0].Visitors != 1 || rep.Days[0].Views != 1 {
		t.Fatalf("days %+v", rep.Days)
	}

	if len(rep.Pages) != 1 || rep.Pages[0].Path != "/" {
		t.Fatalf("pages %+v", rep.Pages)
	}

	if len(rep.NotFound) != 1 || rep.NotFound[0].VisitorDays != 2 || rep.NotFoundViews != 3 {
		t.Fatalf("not found %+v, %d views", rep.NotFound, rep.NotFoundViews)
	}
}
