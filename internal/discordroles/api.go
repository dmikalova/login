// Package discordroles gives site roles from the Discord roles of a user
// (ADR 0007). An admin links a Discord role of a server to a site role. The
// bot of the service reads the roles of a member with the Discord REST API.
// It needs no privileged intent.
package discordroles

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// DefaultBaseURL is the Discord REST API.
const DefaultBaseURL = "https://discord.com/api/v10"

// codeUnknownMember is the Discord error code of a user who is not a member
// of the server.
const codeUnknownMember = 10007

// ErrNoBot is an API without a bot token.
var ErrNoBot = errors.New("the Discord bot token is not set")

// API calls the Discord REST API as the bot.
type API struct {
	Token string
	// BaseURL is DefaultBaseURL when empty. Tests set a fake.
	BaseURL string
	HTTP    *http.Client
}

// Guild is a Discord server that the bot is a member of.
type Guild struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Role is a Discord role of a server.
type Role struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Position int    `json:"position"`
	// Managed is a role of an integration, such as the role of a bot.
	Managed bool `json:"managed"`
}

// On reports whether the API has a bot token.
func (a *API) On() bool { return a != nil && a.Token != "" }

// Guilds returns the servers of the bot, by name.
func (a *API) Guilds(ctx context.Context) ([]Guild, error) {
	var out []Guild
	if _, err := a.get(ctx, "/users/@me/guilds", &out); err != nil {
		return nil, err
	}

	slices.SortFunc(out, func(x, y Guild) int {
		return cmp.Or(strings.Compare(strings.ToLower(x.Name), strings.ToLower(y.Name)),
			strings.Compare(x.ID, y.ID))
	})

	return out, nil
}

// Roles returns the roles of a server that a member can have, the highest
// first. It leaves out @everyone and the roles of integrations.
func (a *API) Roles(ctx context.Context, guildID string) ([]Role, error) {
	var all []Role
	if _, err := a.get(ctx, "/guilds/"+url.PathEscape(guildID)+"/roles", &all); err != nil {
		return nil, err
	}

	out := slices.DeleteFunc(all, func(r Role) bool { return r.ID == guildID || r.Managed })
	slices.SortFunc(out, func(x, y Role) int { return y.Position - x.Position })

	return out, nil
}

// MemberRoles returns the role IDs of a member of a server. It returns
// false for a user who is not a member.
func (a *API) MemberRoles(ctx context.Context, guildID, userID string) ([]string, bool, error) {
	var m struct {
		Roles []string `json:"roles"`
	}

	code, err := a.get(ctx,
		"/guilds/"+url.PathEscape(guildID)+"/members/"+url.PathEscape(userID), &m)
	if code == codeUnknownMember {
		return nil, false, nil
	}

	if err != nil {
		return nil, false, err
	}

	return m.Roles, true, nil
}

// get decodes the answer of a GET into out. For an error answer it also
// returns the Discord error code.
func (a *API) get(ctx context.Context, path string, out any) (int, error) {
	if !a.On() {
		return 0, ErrNoBot
	}

	base := cmp.Or(a.BaseURL, DefaultBaseURL)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
	if err != nil {
		return 0, fmt.Errorf("make the Discord request: %w", err)
	}

	req.Header.Set("Authorization", "Bot "+a.Token)
	req.Header.Set("User-Agent", "DiscordBot (https://login.keyforge.cards, 1)")

	hc := a.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}

	resp, err := hc.Do(req)
	if err != nil {
		return 0, fmt.Errorf("ask Discord: %w", err)
	}

	defer func() { _ = resp.Body.Close() }()

	body := io.LimitReader(resp.Body, 1<<20)

	if resp.StatusCode != http.StatusOK {
		var e struct {
			Code int `json:"code"`
		}

		_ = json.NewDecoder(body).Decode(&e)

		return e.Code, fmt.Errorf("ask Discord: status %d, code %d", resp.StatusCode, e.Code)
	}

	if err := json.NewDecoder(body).Decode(out); err != nil {
		return 0, fmt.Errorf("read the Discord answer: %w", err)
	}

	return 0, nil
}
