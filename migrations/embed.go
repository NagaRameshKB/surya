// Package migrations embeds the ordered SQL migrations applied by internal/dbmigrate.
package migrations

import "embed"

// FS holds every *.sql migration, applied in lexical order.
//
//go:embed *.sql
var FS embed.FS
