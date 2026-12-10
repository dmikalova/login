// Package sitedata reaches the account data that the keyforge.cards sites
// keep on their servers, such as the deck data of decks.keyforge.cards
// (ADR 0004). The data export of an account asks each site for its data.
// The delete of an account deletes the data on each site.
//
// Each site serves two endpoints:
//
//	GET    {origin}/internal/users/{id}/export   the data as JSON
//	DELETE {origin}/internal/users/{id}          delete the data; 2xx when done
//
// Each call has a Google ID token of the service account of the login
// service, for the audience {origin}. The site checks it with the idtoken
// package.
package sitedata

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// The bounds of the calls to the sites.
const (
	// callTimeout bounds one call to a site.
	callTimeout = 10 * time.Second
	// maxExport is the largest export of one site.
	maxExport = 32 << 20
	// maxToken bounds the ID token from the metadata server.
	maxToken = 16 << 10
)

// metadataIdentity gives an ID token of the service account of the Cloud
// Run service.
const metadataIdentity = "http://metadata.google.internal/computeMetadata/v1/instance/" +
	"service-accounts/default/identity"

// The statuses of a Section.
const (
	StatusOK          = "ok"
	StatusUnavailable = "unavailable"
)

// Site is one site that keeps account data.
type Site struct {
	// Name is the short name, such as "decks".
	Name string
	// Origin is the https origin, such as "https://decks.keyforge.cards".
	// It is also the audience of the ID token.
	Origin string
}

// ParseSites parses a list of name=origin pairs, split at commas and
// spaces, such as "decks=https://decks.keyforge.cards". Empty gives no
// sites.
func ParseSites(s string) ([]Site, error) {
	var out []Site

	seen := map[string]bool{}

	for f := range strings.FieldsFuncSeq(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
		name, origin, ok := strings.Cut(f, "=")
		name = strings.ToLower(strings.TrimSpace(name))
		origin = strings.TrimRight(strings.TrimSpace(origin), "/")

		u, err := url.Parse(origin)
		if !ok || name == "" || err != nil || u.Host == "" || u.Path != "" ||
			(u.Scheme != "https" && u.Scheme != "http") {
			return nil, fmt.Errorf("site %q is not name=origin", f)
		}

		if seen[name] {
			return nil, fmt.Errorf("site %q is in the list twice", name)
		}

		seen[name] = true

		out = append(out, Site{Name: name, Origin: origin})
	}

	return out, nil
}

// Section is the data of one site in the data export.
type Section struct {
	Site   string `json:"site"`
	Origin string `json:"origin"`
	// Status is StatusOK, or StatusUnavailable when the site did not answer.
	Status string `json:"status"`
	// Note tells the person what to do when the data is not there.
	Note string `json:"note,omitempty"`
	// Data is the export of the site, as the site sends it.
	Data json.RawMessage `json:"data,omitempty"`
}

// Client calls the account data endpoints of the sites.
type Client struct {
	Sites []Site
	// Token returns a Google ID token for an audience. Nil means the
	// metadata server of Cloud Run.
	Token func(ctx context.Context, audience string) (string, error)
	// HTTP calls the sites. Nil gets a client with a timeout.
	HTTP *http.Client
}

// Enabled reports whether c has a site.
func (c *Client) Enabled() bool { return c != nil && len(c.Sites) > 0 }

// Site returns the site with the name.
func (c *Client) Site(name string) (Site, bool) {
	if c == nil {
		return Site{}, false
	}

	for _, s := range c.Sites {
		if s.Name == name {
			return s, true
		}
	}

	return Site{}, false
}

// Names returns the names of the sites.
func (c *Client) Names() []string {
	if c == nil {
		return nil
	}

	out := make([]string, 0, len(c.Sites))
	for _, s := range c.Sites {
		out = append(out, s.Name)
	}

	return out
}

// Export asks each site for the data of a user at the same time. A site
// that fails gets a section with StatusUnavailable, so one site never
// stops the export.
func (c *Client) Export(ctx context.Context, userID string) []Section {
	if !c.Enabled() {
		return []Section{}
	}

	out := make([]Section, len(c.Sites))

	var wg sync.WaitGroup

	for i, s := range c.Sites {
		wg.Go(func() {
			out[i] = Section{Site: s.Name, Origin: s.Origin, Status: StatusOK}

			data, err := c.export(ctx, s, userID)
			if err != nil {
				out[i].Status = StatusUnavailable
				out[i].Note = "The site did not answer. Download your data again later to get the data of " +
					s.Origin + "."

				return
			}

			out[i].Data = data
		})
	}

	wg.Wait()

	return out
}

func (c *Client) export(ctx context.Context, s Site, userID string) (json.RawMessage, error) {
	res, err := c.call(ctx, http.MethodGet, s, "/internal/users/"+url.PathEscape(userID)+"/export")
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(res.Body, maxExport+1))
	if err != nil {
		return nil, fmt.Errorf("read the export of %s: %w", s.Name, err)
	}

	switch {
	case res.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("the export of %s: status %d", s.Name, res.StatusCode)
	case len(body) > maxExport:
		return nil, fmt.Errorf("the export of %s is too large", s.Name)
	case !json.Valid(body):
		return nil, fmt.Errorf("the export of %s is not JSON", s.Name)
	}

	return json.RawMessage(bytes.TrimSpace(body)), nil
}

// Delete deletes the data of a user on a site. It returns nil only when
// the site confirms the delete.
func (c *Client) Delete(ctx context.Context, s Site, userID string) error {
	res, err := c.call(ctx, http.MethodDelete, s, "/internal/users/"+url.PathEscape(userID))
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()

	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, maxToken))

	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("the delete on %s: status %d", s.Name, res.StatusCode)
	}

	return nil
}

// call sends one request with an ID token for the site.
func (c *Client) call(
	ctx context.Context,
	method string,
	s Site,
	path string,
) (*http.Response, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)

	token, err := c.token(ctx, s.Origin)
	if err != nil {
		cancel()

		return nil, fmt.Errorf("the ID token for %s: %w", s.Name, err)
	}

	req, err := http.NewRequestWithContext(ctx, method, s.Origin+path, nil)
	if err != nil {
		cancel()

		return nil, fmt.Errorf("the request to %s: %w", s.Name, err)
	}

	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")

	res, err := c.client().Do(req)
	if err != nil {
		cancel()

		// The URL error names the user ID; keep only its cause.
		if ue := (*url.Error)(nil); errors.As(err, &ue) {
			err = ue.Err
		}

		return nil, fmt.Errorf("call %s: %w", s.Name, err)
	}

	res.Body = cancelBody{ReadCloser: res.Body, cancel: cancel}

	return res, nil
}

// cancelBody ends the context of a call when the caller closes the body.
type cancelBody struct {
	io.ReadCloser

	cancel context.CancelFunc
}

func (b cancelBody) Close() error {
	err := b.ReadCloser.Close()
	b.cancel()

	return err
}

func (c *Client) client() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}

	return &http.Client{Timeout: callTimeout}
}

func (c *Client) token(ctx context.Context, audience string) (string, error) {
	if c.Token != nil {
		return c.Token(ctx, audience)
	}

	return metadataToken(ctx, audience)
}

// metadataToken reads an ID token for the audience from the metadata server.
func metadataToken(ctx context.Context, audience string) (string, error) {
	u := metadataIdentity + "?audience=" + url.QueryEscape(audience)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}

	req.Header.Set("Metadata-Flavor", "Google")

	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("the metadata server: %w", err)
	}
	defer func() { _ = res.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(res.Body, maxToken))
	if err != nil {
		return "", fmt.Errorf("read the ID token: %w", err)
	}

	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("the metadata server: status %d", res.StatusCode)
	}

	tok := string(bytes.TrimSpace(body))
	if tok == "" {
		return "", errors.New("the metadata server gave an empty ID token")
	}

	return tok, nil
}
