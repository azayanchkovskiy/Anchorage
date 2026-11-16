package store

// Go module proxy state (migration 306; internal/packages/goproxy):
//
//   - projects.go_proxy_url: upstream Go module proxy of the project's
//     caching proxy mode ("" = hosted only). Modules fetched through it are
//     regular go artifacts with "proxied": true in their metadata.
//
// The column has a migration of its own (like npm_proxy_url, 305), so a
// schema rebuilt without it (tests downgrading the projects table) gets it
// back.
func init() {
	RegisterMigration(306, "projects_go_proxy_url", `
ALTER TABLE projects ADD COLUMN go_proxy_url TEXT NOT NULL DEFAULT '';
`)
}
