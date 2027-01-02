//go:build mage

package main

import (
	"context"
	"os"

	"github.com/dmikalova/project-standards/dev"
	"github.com/magefile/mage/sh"
)

// Dev runs the service at http://localhost:8080 with the test sign-in, a
// store in memory with sample data, and no database or secrets. Sign in at
// /dev/sign-in?as=admin&next=/admin/ (as=user gets 403 on the hub). It
// builds and reloads after each change in internal/ or cmd/.
func Dev(ctx context.Context) error {
	// The test sign-in is in this build only, never in the production one.
	if err := os.Setenv("GOFLAGS", "-tags=devsignin"); err != nil {
		return err
	}

	return dev.Run(ctx, dev.Options{
		Main:     "./cmd/login",
		Args:     []string{"-dev-sign-in"},
		Generate: func() error { return sh.RunV("go", "tool", "templ", "generate", "-path", templDir) },
	})
}
