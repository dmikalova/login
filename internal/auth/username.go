package auth

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"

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

// SetUsername changes the user name, which is also the name that the sites
// show. A user can change the case of their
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

	u.Username, u.Name, u.UpdatedAt = n, n, s.now()

	if err := s.Store.UpdateUser(ctx, u); err != nil {
		if errors.Is(err, store.ErrUsernameTaken) {
			return store.User{}, ErrUsernameTaken
		}

		return store.User{}, err
	}

	return u, nil
}

// fallbackUsername starts the user name of a person whose provider name has
// too few letters.
const fallbackUsername = "player"

// maxUsernameTries bounds the numbered names that AssignUsername tries.
const maxUsernameTries = 1000

// unaccented spells the letters that have no decomposition into ASCII.
var unaccented = strings.NewReplacer(
	"Đ", "D", "đ", "d", "Ł", "L", "ł", "l", "Ø", "O", "ø", "o",
	"ß", "ss", "Æ", "AE", "æ", "ae", "Œ", "OE", "œ", "oe", "Þ", "Th", "þ", "th",
)

// UsernameBase makes a user name from a provider name: the letters and
// digits without their accents, at most MaxUsername.
func UsernameBase(name string) string {
	var b strings.Builder

	for _, r := range norm.NFKD.String(unaccented.Replace(name)) {
		if r < unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r)) {
			b.WriteRune(r)
		}
	}

	out := b.String()
	if len(out) > MaxUsername {
		out = out[:MaxUsername]
	}

	if _, err := CheckUsername(out); err != nil {
		return fallbackUsername
	}

	return out
}

// numbered is the base with the number n at its end, cut to fit MaxUsername.
func numbered(base string, n int) string {
	suffix := strconv.Itoa(n)

	return base[:min(len(base), MaxUsername-len(suffix))] + suffix
}

// AssignUsername gives the user the first free user name made from the
// provider name: the base, then the base with 2, 3 and so on.
func (s *Service) AssignUsername(
	ctx context.Context,
	u store.User,
	name string,
) (store.User, error) {
	base := UsernameBase(name)

	for i := 1; i <= maxUsernameTries; i++ {
		n := base
		if i > 1 || base == fallbackUsername {
			n = numbered(base, i)
		}

		u.Username, u.Name, u.UpdatedAt = n, n, s.now()

		err := s.Store.UpdateUser(ctx, u)
		if errors.Is(err, store.ErrUsernameTaken) {
			continue
		}

		return u, err
	}

	return store.User{}, ErrUsernameTaken
}

// MergeNames makes the user name the only name of each user. A user
// without a user name gets one from the old display name.
func (s *Service) MergeNames(ctx context.Context) (int, error) {
	users, err := s.Store.UsersToRename(ctx)
	if err != nil {
		return 0, err
	}

	for i, u := range users {
		if u.Username != "" {
			u.Name, u.UpdatedAt = u.Username, s.now()
			err = s.Store.UpdateUser(ctx, u)
		} else {
			_, err = s.AssignUsername(ctx, u, u.Name)
		}

		if err != nil {
			return i, fmt.Errorf("merge the names of user %s: %w", u.ID, err)
		}
	}

	return len(users), nil
}
