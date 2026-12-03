// Package avatar picks and finds the card art avatars.
//
// An avatar is a card ID and the version of a crop rule. The account keeps
// only these two values; this package computes the image and the crop box
// from the current dataset of keyforge-data.
//
// Only a card with art can be an avatar: it needs a printing with an image
// and without the "blank art box" error, and it is not a reference card.
package avatar

import (
	"math/rand/v2"
	"slices"
	"strings"
	"unicode"

	"github.com/dmikalova/keyforge-data/card"

	"github.com/dmikalova/login/client"
)

// CropVersion is the version of the crop rule that new avatars get.
const CropVersion = 1

// The crop boxes of rule 1, in the 300×420 card image (x, y, size).
//
//   - A normal card: the art box is about x 20 to 280 and y 15 to 215,
//     above the title banner. The points that keyforge-data's BlankArt
//     checks are at its center. The circle is 190 wide and stays above the
//     banner.
//   - A gigantic creature: the image is two halves, turned and joined
//     (keyforge-data images.Gigantic). The art half is on top, and its art
//     runs into the base half down to about y 250. The rule always crops
//     the art half: a circle 210 wide that starts at y 30.
var (
	cropNormal   = [3]int{55, 22, 190}
	cropGigantic = [3]int{45, 30, 210}
)

// Entry is a card that can be an avatar.
type Entry struct {
	CardID   string
	Title    string
	House    string
	Image    string
	Gigantic bool
	folded   string
}

// Crop returns the crop box of the entry under a crop rule version.
// Unknown versions use the newest rule.
func (e Entry) Crop(version int) [3]int {
	_ = version // Rule 1 is the only rule so far.

	if e.Gigantic {
		return cropGigantic
	}

	return cropNormal
}

// Avatar returns the avatar of the entry for a token or a page.
func (e Entry) Avatar(version int) *client.Avatar {
	return &client.Avatar{CardID: e.CardID, Image: e.Image, Crop: e.Crop(version)}
}

// Index holds the cards that can be avatars.
type Index struct {
	entries []Entry
	byID    map[string]int
}

// Build makes the index of a dataset.
func Build(ds *card.Dataset) *Index {
	ix := &Index{byID: map[string]int{}}

	for i := range ds.Cards {
		c := &ds.Cards[i]
		if c.HasFlag("reference") {
			continue
		}

		img := artImage(c.Printings)
		if img == "" {
			continue
		}

		ix.byID[c.ID] = len(ix.entries)
		ix.entries = append(ix.entries, Entry{
			CardID:   c.ID,
			Title:    c.Title,
			House:    c.House,
			Image:    img,
			Gigantic: c.HasFlag("gigantic"),
			folded:   fold(c.Folded + " " + c.Title),
		})
	}

	return ix
}

// artImage returns the image of the newest printing that has art: an image
// and no blank art box. It prefers a printing that is not a maverick.
func artImage(ps []card.Printing) string {
	pick := ""

	for _, p := range slices.Backward(ps) {

		if p.Image == "" || slices.Contains(p.Errors, card.ErrBlankArt) {
			continue
		}

		if !p.Maverick {
			return p.Image
		}

		if pick == "" {
			pick = p.Image
		}
	}

	return pick
}

// Len returns the number of cards.
func (ix *Index) Len() int { return len(ix.entries) }

// Get returns the entry of a card ID.
func (ix *Index) Get(id string) (Entry, bool) {
	i, ok := ix.byID[id]
	if !ok {
		return Entry{}, false
	}

	return ix.entries[i], true
}

// Random returns a random entry. It reports false for an empty index. An
// avatar is not a secret, so math/rand is enough.
func (ix *Index) Random() (Entry, bool) {
	if len(ix.entries) == 0 {
		return Entry{}, false
	}

	return ix.entries[rand.IntN(len(ix.entries))], true
}

// MaxQuery is the longest search text.
const MaxQuery = 64

// Search returns up to limit entries whose title contains every word of q.
// Titles that start with q come first.
func (ix *Index) Search(q string, limit int) []Entry {
	q = fold(q)
	if q == "" || len(q) > MaxQuery {
		return nil
	}

	words := strings.Fields(q)

	var first, rest []Entry

	for _, e := range ix.entries {
		if !containsAll(e.folded, words) {
			continue
		}

		if strings.HasPrefix(e.folded, q) {
			first = append(first, e)
		} else {
			rest = append(rest, e)
		}

		if len(first) >= limit {
			break
		}
	}

	out := slices.Concat(first, rest)
	if len(out) > limit {
		out = out[:limit]
	}

	return out
}

func containsAll(s string, words []string) bool {
	for _, w := range words {
		if !strings.Contains(s, w) {
			return false
		}
	}

	return true
}

// fold makes text lowercase ASCII-ish for search: Æ becomes ae, and other
// punctuation becomes a space.
func fold(s string) string {
	s = strings.NewReplacer("Æ", "ae", "æ", "ae").Replace(strings.ToLower(s))

	var b strings.Builder

	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		} else {
			b.WriteByte(' ')
		}
	}

	return strings.Join(strings.Fields(b.String()), " ")
}
