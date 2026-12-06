package migrations

import "embed"

// FS embeds all SQL migration files for the Identra database schema.
//
//go:embed *.sql
var FS embed.FS
