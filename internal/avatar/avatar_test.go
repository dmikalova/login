package avatar

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dmikalova/keyforge-data/card"
)

// Dataset returns a small dataset for tests: a normal card, a gigantic, a
// card with a blank art box, a card without an image, a reference card and
// a card with only a maverick image.
func Dataset() *card.Dataset {
	return &card.Dataset{
		Version: "test",
		Cards: []card.Card{
			{
				ID:     "troll-brobnar",
				Title:  "Troll",
				Folded: "troll",
				House:  "brobnar",
				Printings: []card.Printing{
					{Set: "cota", Number: "100", Image: "cota/100.webp"},
					{Set: "mm", Number: "120", Image: "mm/120.webp"},
				},
			},
			{
				ID:     "ultra-gravitron-logos",
				Title:  "Ultra Gravitron",
				Folded: "ultra gravitron",
				House:  "logos",
				Flags: []string{
					"gigantic",
				},
				Printings: []card.Printing{{Set: "wc", Number: "210", Image: "wc/210.webp"}},
			},
			{ID: "mercy-sanctum", Title: "Mercy", Folded: "mercy", Printings: []card.Printing{
				{
					Set:    "vm23",
					Number: "1",
					Image:  "vm23/1.webp",
					Errors: []string{card.ErrBlankArt},
				},
			}},
			{
				ID:        "no-image",
				Title:     "No Image",
				Folded:    "no image",
				Printings: []card.Printing{{Set: "x", Number: "1"}},
			},
			{
				ID:        "ref",
				Title:     "Rules",
				Folded:    "rules",
				Flags:     []string{"reference"},
				Printings: []card.Printing{{Image: "r/1.webp"}},
			},
			{
				ID:     "aember-imp-dis",
				Title:  "Æmber Imp",
				Folded: "aember imp",
				House:  "dis",
				Printings: []card.Printing{
					{Set: "cota", Number: "50", Image: "cota/50.webp"},
					{Set: "wc", Number: "60", Image: "wc/60.webp", Maverick: true},
				},
			},
		},
	}
}

func TestBuildSkipsCardsWithoutArt(t *testing.T) {
	ix := Build(Dataset())
	if ix.Len() != 3 {
		t.Fatalf("len = %d, want 3", ix.Len())
	}

	for _, id := range []string{"mercy-sanctum", "no-image", "ref"} {
		if _, ok := ix.Get(id); ok {
			t.Fatalf("%s must not be an avatar", id)
		}
	}

	troll, _ := ix.Get("troll-brobnar")
	if troll.Image != "mm/120.webp" {
		t.Fatalf("newest printing: %s", troll.Image)
	}

	imp, _ := ix.Get("aember-imp-dis")
	if imp.Image != "cota/50.webp" {
		t.Fatalf("a maverick image must lose to a normal one: %s", imp.Image)
	}

	for range 50 {
		e, ok := ix.Random()
		if !ok || e.CardID == "mercy-sanctum" {
			t.Fatalf("random %+v", e)
		}
	}
}

func TestCropRules(t *testing.T) {
	ix := Build(Dataset())
	g, _ := ix.Get("ultra-gravitron-logos")
	n, _ := ix.Get("troll-brobnar")

	if g.Crop(1) == n.Crop(1) {
		t.Fatal("a gigantic needs its own crop")
	}

	for _, e := range []Entry{g, n} {
		c := e.Crop(CropVersion)
		if c[0] < 0 || c[1] < 0 || c[0]+c[2] > 300 || c[1]+c[2] > 420 {
			t.Fatalf("crop %v leaves the image", c)
		}
	}

	// The gigantic crop stays in the art above the base text box.
	if c := g.Crop(1); c[1]+c[2] > 250 {
		t.Fatalf("gigantic crop %v leaves the art half", c)
	}

	a := n.Avatar(CropVersion)
	if a.CardID != "troll-brobnar" || a.Image != "mm/120.webp" {
		t.Fatalf("avatar %+v", a)
	}
}

func TestSearch(t *testing.T) {
	ix := Build(Dataset())

	if got := ix.Search("æmber", 10); len(got) != 1 || got[0].CardID != "aember-imp-dis" {
		t.Fatalf("search æmber: %+v", got)
	}

	if got := ix.Search("GRAVITRON", 10); len(got) != 1 {
		t.Fatalf("search gravitron: %+v", got)
	}

	if got := ix.Search("mercy", 10); len(got) != 0 {
		t.Fatal("search found a card without art")
	}

	if ix.Search("", 10) != nil {
		t.Fatal("empty query")
	}
}

func TestLoader(t *testing.T) {
	ds, _ := json.Marshal(Dataset())

	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	mux.HandleFunc("/latest.json", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(card.Latest{Version: "v1", URL: srv.URL + "/v1.json"})
	})
	mux.HandleFunc("/v1.json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(ds) })

	l := NewLoader(srv.URL+"/latest.json", nil)
	if err := l.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}

	if l.Current() == nil || l.Current().Len() != 3 {
		t.Fatal("loader index")
	}
}
