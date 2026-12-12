// Package web embeds the built operations console (web/dist, produced by `npm run build` and
// committed so that air-gapped builds need no Node toolchain; `make check-web` proves the
// committed build matches the sources).
package web

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var dist embed.FS

// Dist returns the console's files rooted at dist/.
func Dist() fs.FS {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		panic(err) // unreachable: dist is embedded at build time
	}
	return sub
}
