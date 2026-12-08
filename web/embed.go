// Package web holds the built React UI so the server ships as one binary.
package web

import "embed"

// Dist is the output of `npm run build`. dist/.gitkeep keeps the pattern
// valid before the first build.
//
//go:embed all:dist
var Dist embed.FS
