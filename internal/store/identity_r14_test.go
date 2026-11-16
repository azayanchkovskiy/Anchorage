package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

// R13-L5: user names are case-insensitive. A database that already holds
// names differing only in case migrates (both kept); new collisions are
// refused on insert and rename; lookups prefer the exact spelling.
func TestUsernameNocaseMigration(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(t)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// Simulate a pre-121 database with case duplicates.
	for _, q := range []string{
		map[dialect]string{dialectSQLite: `DROP TRIGGER users_username_nocase_insert`,
			dialectPostgres: `DROP TRIGGER users_username_nocase_insert ON users`}[testDialect],
		map[dialect]string{dialectSQLite: `DROP TRIGGER users_username_nocase_update`,
			dialectPostgres: `DROP TRIGGER users_username_nocase_update ON users; DROP FUNCTION users_username_nocase`}[testDialect],
		`DROP INDEX users_username_nocase`,
		`DELETE FROM schema_migrations WHERE version=121`,
	} {
		if _, err := s.DB.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	for _, n := range []string{"Bob", "bob"} {
		if err := s.CreateUser(ctx, &User{Username: n, PasswordHash: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.migrate(ctx); err != nil {
		t.Fatalf("migration over case duplicates: %v", err)
	}
	if u, err := s.GetUserByName(ctx, "bob"); err != nil || u.Username != "bob" {
		t.Fatalf("exact spelling: %+v %v", u, err)
	}
	if u, err := s.GetUserByName(ctx, "BOB"); err != nil || u.Username != "Bob" {
		t.Fatalf("case-insensitive lookup (oldest): %+v %v", u, err)
	}
	if err := s.CreateUser(ctx, &User{Username: "BOB", PasswordHash: "x"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("new case collision: %v", err)
	}
	if err := s.CreateUser(ctx, &User{Username: "carol", PasswordHash: "x"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`UPDATE users SET username='CAROL' WHERE username='carol'`); err != nil {
		t.Fatalf("renaming to own case variant: %v", err)
	}
	if _, err := s.DB.Exec(`UPDATE users SET username='BOB' WHERE username='CAROL'`); err == nil || !isUnique(err) {
		t.Fatalf("rename into a collision: %v", err)
	}

	// Sessions: all but one / admins count / conversion to local.
	u, _ := s.GetUserByName(ctx, "bob")
	var keep Session
	for i := 0; i < 3; i++ {
		ss := &Session{UserID: u.ID, ExpiresAt: time.Now().Add(time.Hour)}
		if err := s.CreateSession(ctx, "h"+string(rune('a'+i)), ss); err != nil {
			t.Fatal(err)
		}
		keep = *ss
	}
	if err := s.DeleteUserSessionsExcept(ctx, u.ID, keep.ID); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.CountUserSessions(ctx, u.ID); n != 1 {
		t.Fatalf("sessions left: %d", n)
	}
	if err := s.ConvertUserToLocal(ctx, u.ID, "hash"); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.CountUserSessions(ctx, u.ID); n != 0 {
		t.Fatalf("sessions after conversion: %d", n)
	}
	if n, err := s.CountAdmins(ctx); err != nil || n != 0 {
		t.Fatalf("admins: %d %v", n, err)
	}
}
