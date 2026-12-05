package main

import "embed"

// webAssets carries the templates and the vendored Bootstrap build, so the
// binary is self-contained and the panel never loads a CDN at runtime.
//
//go:embed all:web
var webAssets embed.FS
