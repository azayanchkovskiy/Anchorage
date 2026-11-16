package store

import (
	"context"
	"testing"
)

func TestGoProxyURL(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(t)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p := &Project{Name: "p"}
	if err := s.CreateProject(ctx, p); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetProjectByName(ctx, "p")
	if err != nil || got.GoProxyURL != "" {
		t.Fatalf("default go_proxy_url: %+v %v", got, err)
	}
	got.GoProxyURL = "https://proxy.golang.org"
	if err := s.UpdateProject(ctx, got); err != nil {
		t.Fatal(err)
	}
	if got, _ = s.GetProject(ctx, p.ID); got.GoProxyURL != "https://proxy.golang.org" {
		t.Fatalf("go_proxy_url not stored: %q", got.GoProxyURL)
	}
	q := &Project{Name: "q", GoProxyURL: "https://proxy.golang.org"}
	if err := s.CreateProject(ctx, q); err != nil {
		t.Fatal(err)
	}
	if got, _ = s.GetProjectByName(ctx, "q"); got.GoProxyURL != "https://proxy.golang.org" {
		t.Fatalf("go_proxy_url not inserted: %q", got.GoProxyURL)
	}
}
