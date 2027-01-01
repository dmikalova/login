package config

import (
	"errors"
	"net/url"
	"slices"
	"strings"

	"github.com/dmikalova/login/client"
)

// MklvAdminHost is the production host of the admin hub of mklv.tech.
const MklvAdminHost = "admin.mklv.tech"

// MklvReturnHosts are the hosts that a return URL of login.mklv.tech may
// name. The match is exact, as in DefaultReturnHosts. A host is in one of
// the two lists only. The host of the admin hub is added when the hub is on.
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
	// AdminHost is the host of the admin hub of the domain. Empty turns the
	// hub off.
	AdminHost   string
	ReturnHosts []string
	// MailFrom is the sender of the sign-in email. Empty turns the email
	// sign-in off on the domain: an email from the other domain would name
	// the wrong site.
	MailFrom string
}

// mklvDomain reads the settings of mklv.tech: MKLV_BASE_URL, MKLV_ADMIN_HOST
// and MKLV_MAIL_FROM. Without MKLV_BASE_URL the domain is off, and it returns
// nil.
func mklvDomain(dev bool) *Domain {
	base := strings.TrimRight(env("MKLV_BASE_URL", ""), "/")
	if base == "" {
		return nil
	}

	hub := strings.ToLower(env("MKLV_ADMIN_HOST", ""))

	// The login host trusts the host of the hub only while the hub is on.
	hosts := MklvReturnHosts
	if hub != "" {
		hosts = slices.Concat(hosts, []string{hub})
	}

	d := &Domain{
		Name:         client.MklvTech,
		BaseURL:      base,
		CookieDomain: string(client.MklvTech),
		AdminHost:    hub,
		ReturnHosts:  hosts,
		MailFrom:     env("MKLV_MAIL_FROM", ""),
	}
	if dev {
		d.CookieDomain = ""
	}

	return d
}

// validateMklv checks the hosts of mklv.tech. A host of another domain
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

	return c.validateMklvHub()
}

// validateMklvHub checks the host of the admin hub of mklv.tech, if it is on.
func (c Config) validateMklvHub() error {
	hub := c.Mklv.AdminHost
	if hub == "" {
		return nil
	}

	if hostname("https://"+hub) != hub {
		return errors.New("MKLV_ADMIN_HOST is not a host name")
	}

	if !c.Dev && hub != MklvAdminHost {
		return errors.New("MKLV_ADMIN_HOST is not " + MklvAdminHost)
	}

	if hub == hostname(c.BaseURL) || hub == c.AdminHost || hub == hostname(c.Mklv.BaseURL) {
		return errors.New("MKLV_ADMIN_HOST is the host of another route")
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
