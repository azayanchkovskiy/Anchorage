// Package deps pins third-party modules that feature packages are about to
// use (kept in go.mod by `go mod tidy` until the real imports land).
// go-ldap is imported by internal/sso, go-smb2 by internal/storage.
package deps
