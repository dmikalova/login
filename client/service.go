package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
)

// ServiceDiscordPath is the service API path of a Discord user, before the
// Discord user ID.
const ServiceDiscordPath = "/api/service/discord/"

// ServiceUser is a user as the service API gives it.
type ServiceUser struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Username string   `json:"username"`
	Roles    []string `json:"roles"`
	Admin    bool     `json:"admin"`
}

// HasRole reports whether the user has a role.
func (u ServiceUser) HasRole(role string) bool { return slices.Contains(u.Roles, role) }

// ErrNoUser is a Discord account that no user signs in with.
var ErrNoUser = errors.New("no user has this account")

// DiscordUser returns the user who signs in with a Discord account. secret
// is the service secret of the login service. It returns ErrNoUser for an
// account without a user.
func (c *Client) DiscordUser(ctx context.Context, secret, discordID string) (ServiceUser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		c.loginURL+ServiceDiscordPath+url.PathEscape(discordID), nil)
	if err != nil {
		return ServiceUser{}, fmt.Errorf("make the request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+secret)

	resp, err := c.http.Do(req)
	if err != nil {
		return ServiceUser{}, fmt.Errorf("ask the login service: %w", err)
	}

	defer func() { _ = resp.Body.Close() }()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return ServiceUser{}, ErrNoUser
	default:
		return ServiceUser{}, fmt.Errorf("ask the login service: status %d", resp.StatusCode)
	}

	var u ServiceUser
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&u); err != nil {
		return ServiceUser{}, fmt.Errorf("read the login answer: %w", err)
	}

	return u, nil
}
