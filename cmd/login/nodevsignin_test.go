//go:build !devsignin

package main

import (
	"flag"
	"testing"
)

// The production build has no flag, no dev run and no route of the test
// sign-in.
func TestNoDevSignInByDefault(t *testing.T) {
	t.Parallel()

	if flag.Lookup("dev-sign-in") != nil {
		t.Fatal("the flag -dev-sign-in exists without the tag devsignin")
	}

	dev, err := devSignIn()
	if err != nil || dev != nil {
		t.Fatalf("devSignIn() = %v, %v; want nil, nil", dev, err)
	}
}
