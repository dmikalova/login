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
