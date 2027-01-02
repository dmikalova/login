//go:build devsignin

package main

import (
	"context"
	"flag"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestAdminHubAfterDevSignIn runs the whole service with -dev-sign-in on a
// free port. It checks that /dev/sign-in?as=admin opens the admin hub, that
// as=user gets 403, and that a request with no cookie gets no page.
func TestAdminHubAfterDevSignIn(t *testing.T) { //nolint:paralleltest // signals the process
	l, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatal(err)
	}

	port := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
	_ = l.Close()

	t.Setenv("PORT", port)

	if err := flag.Set("dev-sign-in", "true"); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)

	go func() { done <- run() }()

	t.Cleanup(func() {
		_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
		<-done
	})

	base := "http://localhost:" + port
	waitUp(t, base+"/health")

	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	get := func(path string, cookies []*http.Cookie) (int, string, []*http.Cookie) {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}

		for _, c := range cookies {
			req.AddCookie(c)
		}

		resp, err := (&http.Client{CheckRedirect: noRedirect}).Do(req)
		if err != nil {
			t.Fatal(err)
		}

		defer func() { _ = resp.Body.Close() }()

		b, _ := io.ReadAll(resp.Body)

		return resp.StatusCode, string(b), resp.Cookies()
	}

	code, _, _ := get("/admin/", nil)
	if code == http.StatusOK {
		t.Fatalf("the hub answered 200 with no sign-in")
	}

	code, _, admin := get("/dev/sign-in?as=admin&next=/admin/", nil)
	if code != http.StatusSeeOther || len(admin) == 0 {
		t.Fatalf("sign-in as admin: %d, %d cookies", code, len(admin))
	}

	for _, page := range []string{"/admin/", "/admin/users?q=admin-tester", "/admin/inbox", "/admin/audit", "/admin/traffic"} {
		code, body, _ := get(page, admin)
		if code != http.StatusOK {
			t.Errorf("GET %s as admin = %d, want 200", page, code)
		}

		if strings.HasPrefix(page, "/admin/users") && !strings.Contains(body, "admin-tester") {
			t.Errorf("GET %s has no sample user", page)
		}
	}

	_, _, user := get("/dev/sign-in?as=user&next=/admin/", nil)

	if code, _, _ := get("/admin/", user); code != http.StatusForbidden {
		t.Errorf("GET /admin/ as user = %d, want 403", code)
	}
}

func waitUp(t *testing.T, u string) {
	t.Helper()

	for range 100 {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, u, nil)
		if err != nil {
			t.Fatal(err)
		}

		if resp, err := http.DefaultClient.Do(req); err == nil {
			_ = resp.Body.Close()

			return
		}

		time.Sleep(100 * time.Millisecond)
	}

	t.Fatalf("the service did not start: %s", u)
}
