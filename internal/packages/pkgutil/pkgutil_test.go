package pkgutil

import (
	"context"
	"errors"
	"testing"
)

func TestValidKeyPath(t *testing.T) {
	for _, s := range []string{"a", "acme/x", "example.com/!azure/go-thing", "1.0.0", "x-1.0.zip", "dev-a.b"} {
		if !ValidKeyPath(s) {
			t.Errorf("ValidKeyPath(%q) = false, want true", s)
		}
	}
	for _, s := range []string{"", ".", "..", "a..b", "a/../b", "a//b", "/a", "a/", "a/./b", `a\b`, "a\x00", "a\nb"} {
		if ValidKeyPath(s) {
			t.Errorf("ValidKeyPath(%q) = true, want false", s)
		}
	}
}

// Publish rejects unsafe key components before touching the store or blobs.
func TestPublishInvalidPath(t *testing.T) {
	for _, pub := range []Publication{
		{Name: "a..b", Version: "1.0"},
		{Name: "a", Version: "1/0"},
		{Name: "a", Version: "1.0", Files: []File{{Name: "../x"}}},
		{Name: "a", Version: "1.0", Files: []File{{Name: "d/x"}}},
	} {
		if _, err := Publish(context.Background(), nil, pub); !errors.Is(err, ErrInvalidPath) {
			t.Errorf("Publish(%+v): err %v, want ErrInvalidPath", pub, err)
		}
	}
}
