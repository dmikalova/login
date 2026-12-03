// Package web renders the pages of the login service and serves its static
// files.
package web

import (
	"embed"
	"io/fs"

	"github.com/dmikalova/mklv-ui/static"
)

//go:embed static
var embedded embed.FS

// Files are the static files under /static/ with versioned URLs.
var Files = static.New(func() fs.FS {
	sub, err := fs.Sub(embedded, "static")
	if err != nil {
		panic(err) // The embed directive guarantees the directory.
	}

	return sub
}())

// Asset returns the versioned URL of a static file.
func Asset(name string) string { return Files.Asset(name) }
