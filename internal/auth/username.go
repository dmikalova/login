package auth

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/dmikalova/login/internal/store"
)

// The limits of a user name.
const (
	MinUsername = 3
	MaxUsername = 20
)

// The errors of a user name.
var (
	ErrBadUsername = fmt.Errorf(
		"a user name has %d to %d letters (a-z), digits, - and _, and starts with a letter or a digit",
		MinUsername,
		MaxUsername,
	)
	ErrReservedUsername = errors.New("this user name is reserved")
	ErrUsernameTaken    = errors.New("another account has this user name")
)

// usernameRE is the form of a user name. db/schema.hcl has the same check.
var usernameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{2,19}$`)

// reserved are the user names that look like the sites, their paths or
// their staff. The check ignores the case, - and _.
var reserved = []string{
	"about", "account", "accounts", "admin", "administrator", "anonymous",
	"api", "auth", "bot", "cards", "contact", "deck", "decks", "delete",
	"dev", "everyone", "feedback", "gallery", "guest", "help", "home",
	"internal", "keyforge", "keyforgecards", "kfc", "login", "logout", "me",
	"mine", "mklv", "mod", "moderator", "mv", "nobody", "none", "null",
	"official", "owner", "privacy", "profile", "root", "search", "security",
	"settings", "signin", "signout", "signup", "site", "staff", "static",
	"support", "sync", "system", "terms", "test", "undefined", "user",
	"username", "users", "www",
}

// CheckUsername returns the user name without the spaces at the ends, or
// ErrBadUsername or ErrReservedUsername.
func CheckUsername(name string) (string, error) {
	n := strings.TrimSpace(name)
	if !usernameRE.MatchString(n) {
		return "", ErrBadUsername
	}

	key := strings.NewReplacer("-", "", "_", "").Replace(strings.ToLower(n))
	if slices.Contains(reserved, key) {
		return "", ErrReservedUsername
	}

	return n, nil
}

// SetUsername changes the user name. A user can change the case of their
// own name.
func (s *Service) SetUsername(ctx context.Context, userID, name string) (store.User, error) {
	n, err := CheckUsername(name)
	if err != nil {
		return store.User{}, err
	}

	u, err := s.Store.User(ctx, userID)
	if err != nil {
		return store.User{}, err
	}

	if u.Username == n {
		return u, nil
	}

	u.Username, u.UpdatedAt = n, s.now()

	if err := s.Store.UpdateUser(ctx, u); err != nil {
		if errors.Is(err, store.ErrUsernameTaken) {
			return store.User{}, ErrUsernameTaken
		}

		return store.User{}, err
	}

	return u, nil
}
