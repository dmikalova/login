//go:build mage

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/magefile/mage/mg"
	"github.com/magefile/mage/sh"
)

// UI holds the browser checks of the pages.
type UI mg.Namespace

// adminPages are the admin pages that Check opens, and a text that each one
// has when the person is signed in as the admin.
var adminPages = []struct{ path, want string }{
	{"/admin/", "Admin"},
	{"/admin/users?q=admin-tester", "admin-tester"},
	{"/admin/inbox", "gallery filter"},
	{"/admin/audit", "admin.user_export"},
	{"/admin/traffic", "gallery.keyforge.cards"},
	{"/admin/roles", "Roles"},
}

// Check builds the service with the test sign-in, starts it on a free port
// with a store in memory and sample data, and opens each main admin page in
// headless Chrome, signed in as the admin through /dev/sign-in. It fails on a
// page without its text, and on a Content Security Policy error in the
// browser log. It needs Chrome (CHROME_BIN, chromium or google-chrome), so it
// is not part of ci:check; the Go test of cmd/login covers the same routes
// without a browser.
func (UI) Check() error {
	chrome, err := findChrome()
	if err != nil {
		return err
	}

	bin := "tmp/ui/login"
	// The tag devsignin adds the test sign-in. The production build has none.
	if err := sh.RunV("go", "build", "-tags", "devsignin", "-o", bin, "./cmd/login"); err != nil {
		return err
	}

	port, err := freePort()
	if err != nil {
		return err
	}

	srv := exec.Command(bin, "-dev-sign-in")
	srv.Env = append(os.Environ(), "PORT="+strconv.Itoa(port))
	srv.Stderr = os.Stderr

	if err := srv.Start(); err != nil {
		return err
	}

	defer func() { _ = srv.Process.Kill() }()

	base := "http://localhost:" + strconv.Itoa(port)
	if err := waitUp(base + "/health"); err != nil {
		return err
	}

	var failed []string

	for _, p := range adminPages {
		if err := openAs(chrome, base, p.path, p.want); err != nil {
			failed = append(failed, err.Error())
		}
	}

	if len(failed) > 0 {
		return errors.New(strings.Join(failed, "\n"))
	}

	fmt.Println("ui:check: every admin page opened signed in")

	return nil
}

// findChrome returns the Chrome binary to run.
func findChrome() (string, error) {
	if c := os.Getenv("CHROME_BIN"); c != "" {
		return c, nil
	}

	for _, name := range []string{"chromium", "google-chrome", "chromium-browser", "chrome"} {
		if p, err := exec.LookPath(name); err == nil {
			return p, nil
		}
	}

	return "", errors.New("ui:check needs Chrome: install chromium or set CHROME_BIN")
}

// openAs signs in as the admin and loads a page in a new headless Chrome, so
// the cookie of /dev/sign-in goes with the redirect to the page.
func openAs(chrome, base, path, want string) error {
	url := base + "/dev/sign-in?as=admin&next=" + urlEscape(path)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	var dom, logs bytes.Buffer

	cmd := exec.CommandContext(ctx, chrome,
		"--headless", "--no-sandbox", "--disable-gpu", "--dump-dom",
		"--enable-logging=stderr", "--v=0", "--virtual-time-budget=5000",
		"--user-data-dir="+os.TempDir()+"/login-ui-"+strconv.Itoa(os.Getpid()), url)
	cmd.Stdout, cmd.Stderr = &dom, &logs

	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: chrome: %w", path, err)
	}

	if !bytes.Contains(dom.Bytes(), []byte(want)) {
		return fmt.Errorf("%s: the page has no %q", path, want)
	}

	if bytes.Contains(logs.Bytes(), []byte("Content Security Policy")) ||
		bytes.Contains(logs.Bytes(), []byte("Refused to")) {
		return fmt.Errorf("%s: a Content Security Policy error in the browser log", path)
	}

	return nil
}

func urlEscape(s string) string {
	return strings.NewReplacer("?", "%3F", "&", "%26", "=", "%3D").Replace(s)
}

// freePort returns a TCP port that no program listens on.
func freePort() (int, error) {
	l, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		return 0, err
	}

	defer func() { _ = l.Close() }()

	addr, ok := l.Addr().(*net.TCPAddr)
	if !ok {
		return 0, errors.New("no TCP address")
	}

	return addr.Port, nil
}

// waitUp waits until the URL answers 200, for up to 30 seconds.
func waitUp(u string) error {
	for range 60 {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, u, nil)
		if err != nil {
			return err
		}

		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}

		time.Sleep(500 * time.Millisecond)
	}

	return fmt.Errorf("the service did not start: %s", u)
}
