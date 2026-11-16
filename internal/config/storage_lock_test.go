package config

import "testing"

func TestStorageLockEnv(t *testing.T) {
	if c, err := Load(""); err != nil || c.Storage.Lock {
		t.Fatalf("default lock: %v %v", c.Storage.Lock, err)
	}
	t.Setenv("ANCHORAGE_STORAGE_LOCK", "1")
	c, err := Load("")
	if err != nil || !c.Storage.Lock {
		t.Fatalf("ANCHORAGE_STORAGE_LOCK=1: %v %v", c.Storage.Lock, err)
	}
}
