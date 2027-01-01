package config

import (
	"errors"
	"net/url"
	"strings"

	"github.com/dmikalova/login/client"
)

// MklvReturnHosts are the hosts that a return URL of login.mklv.tech may
// name. The match is exact, as in DefaultReturnHosts. A host is in one of
// the two lists only.
var MklvReturnHosts = []string{
	"mklv.tech",
	"tasks.mklv.tech",
	"login.mklv.tech",
}

// Domain is the configuration of a parent domain after the first one.
type Domain struct {
	Name client.Domain
	// BaseURL is the origin of the login host.
	BaseURL string
	// CookieDomain is empty in dev.
	CookieDomain string
	ReturnHosts  []string
	// MailFrom is the sender of the sign-in email. Empty turns the email
	// sign-in off on the domain: an email from the other domain would name
	// the wrong site.
	MailFrom string
}

// mklvDomain reads the settings of mklv.tech: MKLV_BASE_URL and
// MKLV_MAIL_FROM. Without MKLV_BASE_URL the domain is off, and it returns
// nil.
func mklvDomain(dev bool) *Domain {
	base := strings.TrimRight(env("MKLV_BASE_URL", ""), "/")
	if base == "" {
		return nil
	}

	d := &Domain{
		Name:         client.MklvTech,
		BaseURL:      base,
		CookieDomain: string(client.MklvTech),
		ReturnHosts:  MklvReturnHosts,
		MailFrom:     env("MKLV_MAIL_FROM", ""),
	}
	if dev {
		d.CookieDomain = ""
	}

	return d
}

// validateMklv checks the login host of mklv.tech. A host of another domain
// cannot set its cookies, and the host of another route would hide it.
func (c Config) validateMklv() error {
	if c.Mklv == nil {
		return nil
	}

	if !c.isOrigin(c.Mklv.BaseURL) {
		return errors.New("MKLV_BASE_URL is not an https origin")
	}

	if !c.Dev && c.Mklv.BaseURL != c.Mklv.Name.LoginURL() {
		return errors.New("MKLV_BASE_URL is not " + c.Mklv.Name.LoginURL())
	}

	if host := hostname(c.Mklv.BaseURL); host == hostname(c.BaseURL) || host == c.AdminHost {
		return errors.New("MKLV_BASE_URL is the host of another route")
	}

	return nil
}

// isOrigin reports whether raw is an https origin, or an http origin in dev.
func (c Config) isOrigin(raw string) bool {
	u, err := url.Parse(raw)

	return err == nil && u.Host != "" && u.Path == "" &&
		(u.Scheme == "https" || (c.Dev && u.Scheme == "http"))
}

func hostname(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}

	return strings.ToLower(u.Hostname())
}

// MklvEmailReady reports whether email sign-in is configured on mklv.tech.
func (c Config) MklvEmailReady() bool {
	return c.EmailReady() && c.Mklv != nil && c.Mklv.MailFrom != ""
}
