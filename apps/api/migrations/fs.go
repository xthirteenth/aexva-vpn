// Package migrations is the embedded Goose history.
// The SQL files stay on disk for review. The API binary carries the same files
// and does not need this directory at runtime.
package migrations

import "embed"

// FS contains 0001 through 0006. The paths are the file names at the root.
//
//go:embed *.sql
var FS embed.FS
