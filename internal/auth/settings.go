package auth

import (
	"context"
	"errors"
	"regexp"

	"github.com/dmikalova/login/internal/store"
)

// ErrBadSetting is a setting key that the sites do not use, or a value that
// the key does not take.
var ErrBadSetting = errors.New("auth: bad setting")

// themeName is the form of a theme name of mklv-ui, such as "dis".
var themeName = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)

// Settings are the setting keys that the sites save, with a test of the
// value. An empty value removes the setting, so no test sees it.
var Settings = map[string]func(string) bool{
	// The theme of every site: the name of an mklv-ui theme.
	"theme": themeName.MatchString,
	// The light or dark mode of every site: an mklv-ui mode, or "system".
	"mode": regexp.MustCompile(`^[a-z]{1,16}$`).MatchString,
	// The first-visit dialogs of the gallery and the decks search help:
	// "seen" after the first visit, or "always" to open it on every visit.
	"gallery.intro": introValue,
	"decks.intro":   introValue,
	// The language of every site: a BCP 47 tag such as "de" or "zh-Hans".
	"lang": regexp.MustCompile(`^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8}){0,2}$`).MatchString,
	// What the deck pages show: the tokens of the display menu, joined with
	// dots, or "-" for none. The decks site checks the tokens.
	"decks.view": regexp.MustCompile(`^[a-z.-]{1,200}$`).MatchString,
}

// introValue is the test of a first-visit dialog setting.
func introValue(v string) bool { return v == "seen" || v == "always" }

// SetSetting sets one setting of the user, and returns the user.
func (s *Service) SetSetting(ctx context.Context, userID, key, value string) (store.User, error) {
	test, ok := Settings[key]
	if !ok || value != "" && !test(value) {
		return store.User{}, ErrBadSetting
	}

	if err := s.Store.SetSetting(ctx, userID, key, value); err != nil {
		return store.User{}, err
	}

	return s.Store.User(ctx, userID)
}
