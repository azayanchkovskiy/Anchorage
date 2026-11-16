package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDatabaseDriver(t *testing.T) {
	for _, k := range []string{"ANCHORAGE_DB_DRIVER", "ANCHORAGE_DB_DSN", "ANCHORAGE_SECRET_KEY"} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
	c, err := Load("")
	if err != nil || c.Database.Driver != DBSQLite || c.Database.Path == "" {
		t.Fatalf("default: %v %+v", err, c.Database)
	}

	path := filepath.Join(t.TempDir(), "c.yaml")
	yaml := "secret_key: k\ndatabase:\n  driver: postgres\n  dsn: postgres://u:p@db/anchorage\n"
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	if c, err = Load(path); err != nil || c.Database.Driver != DBPostgres || c.Database.DSN != "postgres://u:p@db/anchorage" {
		t.Fatalf("yaml: %v %+v", err, c.Database)
	}

	t.Setenv("ANCHORAGE_DB_DRIVER", "postgres")
	if _, err = Load(""); err == nil || !strings.Contains(err.Error(), "ANCHORAGE_DB_DSN") {
		t.Fatalf("postgres without dsn: %v", err)
	}
	t.Setenv("ANCHORAGE_DB_DSN", "host=db dbname=anchorage")
	if _, err = Load(""); err == nil || !strings.Contains(err.Error(), "ANCHORAGE_SECRET_KEY") {
		t.Fatalf("postgres without secret key: %v", err)
	}
	t.Setenv("ANCHORAGE_SECRET_KEY", "0123456789abcdef0123456789abcdef")
	if c, err = Load(""); err != nil || c.Database.DSN != "host=db dbname=anchorage" {
		t.Fatalf("env: %v %+v", err, c.Database)
	}
	t.Setenv("ANCHORAGE_DB_DRIVER", "mysql")
	if _, err = Load(""); err == nil {
		t.Fatal("unknown driver accepted")
	}
}
