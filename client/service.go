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

// ServiceDiscordRolePath is the service API path of the Discord accounts of
// the users with a role, before the role.
const ServiceDiscordRolePath = "/api/service/discord-role/"

// ServiceRolePath is the service API path of the users of a role, before
// the role.
const ServiceRolePath = "/api/service/role/"

// ServiceUserPath is the service API path of a user, before the user ID.
const ServiceUserPath = "/api/service/user/"

// ServiceUser is a user as the service API gives it.
type ServiceUser struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Username string `json:"username"`
	// Roles are the roles at the time of the request: the roles that an
	// admin gave and the roles of the Discord roles (ADR 0007). The list of
	// the users of a role leaves them out.
	Roles []string `json:"roles"`
	Admin bool     `json:"admin"`
	// DiscordID is the Discord account that the user signs in with, or ""
	// for none. Only UserByID gives it.
	DiscordID string `json:"discord_id,omitempty"`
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

// DiscordAccounts returns the Discord account IDs of the users with a role.
// secret is the service secret of the login service.
func (c *Client) DiscordAccounts(ctx context.Context, secret, role string) ([]string, error) {
	var ids []string

	return ids, c.serviceGet(ctx, secret, ServiceDiscordRolePath+url.PathEscape(role), &ids)
}

// RoleUsers returns the users with a role: their ID, name and user name,
// sorted by user name. secret is the service secret of the login service.
func (c *Client) RoleUsers(ctx context.Context, secret, role string) ([]ServiceUser, error) {
	var users []ServiceUser

	return users, c.serviceGet(ctx, secret, ServiceRolePath+url.PathEscape(role), &users)
}

// UserByID returns a user with the roles at the time of the request. A site
// checks them before a change, because the roles in a token can be up to 15
// minutes old. secret is the service secret of the login service. It returns
// ErrNoUser for an unknown user.
func (c *Client) UserByID(ctx context.Context, secret, userID string) (ServiceUser, error) {
	var u ServiceUser

	return u, c.serviceGet(ctx, secret, ServiceUserPath+url.PathEscape(userID), &u)
}

// serviceGet reads one answer of the service API into out.
func (c *Client) serviceGet(ctx context.Context, secret, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.loginURL+path, nil)
	if err != nil {
		return fmt.Errorf("make the request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+secret)

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("ask the login service: %w", err)
	}

	defer func() { _ = resp.Body.Close() }()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return ErrNoUser
	default:
		return fmt.Errorf("ask the login service: status %d", resp.StatusCode)
	}

	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out); err != nil {
		return fmt.Errorf("read the login answer: %w", err)
	}

	return nil
}
