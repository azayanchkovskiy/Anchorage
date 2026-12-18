package perf

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"anchorage/internal/store"
)

func TestStackIsolation(t *testing.T) {
	for _, name := range isolatedEnv {
		t.Setenv(name, "")
	}
	forged := &Stack{ID: "ancperf-00000000000000000000", owner: "ancperf-11111111111111111111"}
	if err := forged.cleanup(t.Context()); err == nil {
		t.Fatal("cleanup accepted another project")
	}
	for k, v := range map[string]string{"DOCKER_HOST": "tcp://unrelated:2375", "DOCKER_CONTEXT": "other", "COMPOSE_PROJECT_NAME": "existing", "ANCHORAGE_DB_DSN": "postgres://external", "ANCHORAGE_S3_ENDPOINT": "outside", "ANCHORAGE_REDIS_URL": "redis://external"} {
		t.Run(k, func(t *testing.T) {
			t.Setenv(k, v)
			if err := checkEnvironment(); err == nil || !strings.Contains(err.Error(), k) || strings.Contains(err.Error(), v) {
				t.Fatalf("expected redacted rejection of %s, got %v", k, err)
			}
		})
	}
	for _, host := range []string{"ssh://remote", "tcp://localhost:2375", "unix://relative", ""} {
		if localEndpoint(host) {
			t.Fatal(host)
		}
	}
	if !localEndpoint("unix:///var/run/docker.sock") {
		t.Fatal("local socket rejected")
	}
	if owned("other", "perf-id", "perf-id") || owned("perf-id", "perf-id", "other") || !owned("perf-id", "perf-id", "perf-id") {
		t.Fatal("ownership check")
	}
}
func TestStackContainerOwner(t *testing.T) {
	for _, owner := range []string{"0:0", "1001:1002", "501:20"} {
		if err := validateOwner(owner); err != nil {
			t.Errorf("%s refused: %v", owner, err)
		}
	}
	for _, owner := range []string{"", "root:root", "100:abc", "100:1\n", "1:2:3"} {
		if validateOwner(owner) == nil {
			t.Fatalf("invalid owner %q", owner)
		}
	}
}

func TestStackCleanup(t *testing.T) {
	if os.Getenv("ANCHORAGE_PERF_INTEGRATION") != "1" {
		t.Skip("requires local Docker")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	first, err := Start(ctx, Config{Profile: "smoke", DB: "sqlite", Ref: "v0.7.2"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := first.Close(context.Background()); err != nil {
			t.Error(err)
		}
	}()
	secondCtx, stop := context.WithCancel(ctx)
	defer stop()
	second, err := Start(secondCtx, Config{Profile: "smoke", DB: "postgres", Ref: "v0.7.2"})
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close(context.Background())
	if first.ID == second.ID || first.URL == second.URL || !strings.HasPrefix(first.URL, "http://127.0.0.1:") {
		t.Fatal("not isolated")
	}
	if err := second.StopApp(ctx); err != nil {
		t.Fatal(err)
	}
	stop()
	select {
	case <-second.done:
	case <-time.After(60 * time.Second):
		t.Fatal("cleanup timed out")
	}
	if err := second.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(second.dir); !os.IsNotExist(err) {
		t.Fatal("leftover temp dir")
	}
	if err := first.ready(ctx); err != nil {
		t.Fatal(err)
	}
	uid, err := first.compose(ctx, "exec", "-T", "app", "id", "-u")
	if err != nil {
		t.Fatal(err)
	}
	owner, err := first.compose(ctx, "exec", "-T", "app", "stat", "-c", "%u", "/data")
	if err != nil {
		t.Fatal(err)
	}
	if uid != owner {
		t.Errorf("app uid %s does not match data directory owner %s", uid, owner)
	}
	if err := first.StopApp(ctx); err != nil {
		t.Fatal(err)
	}
	st, err := store.OpenDriver(first.Config.DB, first.DBSource())
	if err != nil {
		t.Fatal(err)
	}
	if err = st.CreateProject(ctx, &store.Project{Name: "fixture-check"}); err != nil {
		st.Close()
		t.Fatal(err)
	}
	if err = st.Close(); err != nil {
		t.Fatal(err)
	}
	if err := first.StartApp(ctx); err != nil {
		t.Fatal(err)
	}
	if err := first.Restart(ctx); err != nil {
		t.Fatal(err)
	}
}
