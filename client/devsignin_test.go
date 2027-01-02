package client_test

import (
	"bytes"
	"os/exec"
	"testing"
)

// The package clienttest has the build tag devsignin, so the production
// build of a site cannot import it. CI runs `go test ./...` without the tag,
// so this test builds the package both ways and runs its tests with the tag.
func TestClienttestNeedsTheTag(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the go tool")
	}

	out, err := exec.Command("go", "build", "./clienttest").CombinedOutput()
	if err == nil || !bytes.Contains(out, []byte("build constraints exclude all Go files")) {
		t.Fatalf("clienttest builds without the tag devsignin: %v\n%s", err, out)
	}

	out, err = exec.Command("go", "test", "-tags", "devsignin", "./clienttest").CombinedOutput()
	if err != nil {
		t.Fatalf("clienttest tests fail with the tag: %v\n%s", err, out)
	}
}
