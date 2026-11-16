package api

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"anchorage/internal/auth"
	"anchorage/internal/imports"
	"anchorage/internal/notify"
	"anchorage/internal/registry/docker"
	"anchorage/internal/store"
	"anchorage/internal/upstream/upstreamtest"
	"anchorage/internal/watch"
)

var sec = cred{"sec", "Security123"}

func newUpstreamEnv(t *testing.T) (*env, *upstreamtest.Registry, *imports.Service) {
	t.Helper()
	e := newEnv(t)
	ctx := context.Background()
	up := upstreamtest.New(t)
	imp := imports.New(e.d, docker.New(e.d))
	imp.HTTP = up.Client()
	imp.AllowHost = func(h string) bool { return h == up.Host || h == "docker.io" || h == "registry-1.docker.io" }
	imports.Attach(e.d, imp)
	ictx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { imp.Start(ictx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	wc := watch.New(e.d, imp)
	wc.HTTP = up.Client()
	wc.Limiter = nil
	wc.Notify = nopNotifier{}
	watch.Attach(e.d, wc)
	h, _ := auth.HashPassword(sec.pass)
	if err := e.d.Store.CreateUser(ctx, &store.User{Username: sec.user, PasswordHash: h, SystemRole: store.SysInfoSec}); err != nil {
		t.Fatal(err)
	}
	e.expect(admin, "POST", "/api/v1/projects", map[string]any{"name": "svc"}, 201)
	e.expect(admin, "POST", "/api/v1/projects/svc/members", map[string]any{"user_id": e.userID("alice"), "role": "developer"}, 201)
	e.expect(admin, "POST", "/api/v1/projects/svc/members", map[string]any{"user_id": e.userID("bob"), "role": "guest"}, 201)
	return e, up, imp
}

type nopNotifier struct{}

func (nopNotifier) NewVersion(int64, *notify.UpstreamInfo) {}

func TestImportAPI(t *testing.T) {
	e, up, imp := newUpstreamEnv(t)
	im := up.AddImage("library/nginx", "1.27", "linux/amd64", 100)
	src := up.Host + "/library/nginx:1.27"
	body := map[string]any{"source": src, "target_repository": "nginx", "platforms": "all",
		"credentials": map[string]string{"username": "u", "password": "top-secret-pw"}}
	e.expect(anon, "POST", "/api/v1/projects/svc/imports", body, 401)
	e.expect(bob, "POST", "/api/v1/projects/svc/imports", body, 403)
	e.expect(sec, "POST", "/api/v1/projects/svc/imports", body, 403)
	var j struct {
		ID             int64  `json:"id"`
		Status         string `json:"status"`
		Project        string `json:"project"`
		RepositoryLink string `json:"repository_link"`
	}
	if code := e.do(alice, "POST", "/api/v1/projects/svc/imports", body, &j); code != 202 || j.Status != "queued" || j.Project != "svc" {
		t.Fatalf("%d %+v", code, j)
	}
	imp.Wait()
	out := e.expect(bob, "GET", fmt.Sprintf("/api/v1/imports/%d", j.ID), nil, 200)
	if !strings.Contains(out, `"status":"done"`) || !strings.Contains(out, im.Digest) || strings.Contains(out, "top-secret-pw") {
		t.Fatalf("job %s", out)
	}
	if out := e.expect(bob, "GET", "/api/v1/projects/svc/imports", nil, 200); !strings.Contains(out, `"target_repository":"nginx"`) {
		t.Fatalf("list %s", out)
	}
	e.expect(cred{"outsider", "x"}, "GET", fmt.Sprintf("/api/v1/imports/%d", j.ID), nil, 401)
	audit, _ := e.d.Store.ListAudit(context.Background(), nil, 50)
	found := false
	for _, a := range audit {
		found = found || a.Action == "image_import_start"
		if strings.Contains(a.Detail, "top-secret-pw") {
			t.Fatal("password in the audit log")
		}
	}
	if !found {
		t.Fatal("no audit entry")
	}
	// Validation and allow list.
	e.expect(alice, "POST", "/api/v1/projects/svc/imports", map[string]any{"source": ""}, 400)
	e.expect(alice, "POST", "/api/v1/projects/svc/imports", map[string]any{"source": "evil.example.com/x:1"}, 403)
	e.expect(alice, "POST", "/api/v1/projects/svc/imports", map[string]any{"source": src, "platforms": 5}, 400)
	e.expect(alice, "POST", "/api/v1/projects/svc/imports", map[string]any{"source": src, "target_tag": "bad tag"}, 400)
	// Inspect.
	up.AddIndex("library/redis", "7", 50, "linux/amd64", "linux/arm64")
	out = e.expect(alice, "POST", "/api/v1/projects/svc/imports/inspect", map[string]any{"source": up.Host + "/library/redis:7"}, 200)
	if !strings.Contains(out, `"platform":"linux/arm64"`) || !strings.Contains(out, `"index":true`) {
		t.Fatalf("inspect %s", out)
	}
	e.expect(alice, "POST", "/api/v1/projects/svc/imports/inspect", map[string]any{"source": up.Host + "/library/none:1"}, 404)
	e.expect(bob, "POST", "/api/v1/projects/svc/imports/inspect", map[string]any{"source": up.Host + "/library/redis:7"}, 403)
}

func TestWatchAPI(t *testing.T) {
	e, up, _ := newUpstreamEnv(t)
	up.AddImage("library/nginx", "1.27", "linux/amd64", 10)
	up.AddImage("library/nginx", "1.28", "linux/amd64", 10)
	body := map[string]any{"kind": "image", "repository": "nginx", "upstream": up.Host + "/library/nginx:1.27"}
	e.expect(bob, "POST", "/api/v1/projects/svc/watches", body, 403)
	var w struct {
		ID      int64  `json:"id"`
		Policy  string `json:"policy"`
		Current string `json:"current"`
	}
	if code := e.do(alice, "POST", "/api/v1/projects/svc/watches", body, &w); code != 201 || w.Policy != "semver" || w.Current != "1.27" {
		t.Fatalf("%d %+v", code, w)
	}
	e.expect(alice, "POST", "/api/v1/projects/svc/watches", body, 409)
	// InfoSec may manage watches (security policy) without being a member.
	e.expect(sec, "POST", "/api/v1/projects/svc/watches", map[string]any{"kind": "image", "repository": "nginx-latest",
		"upstream": up.Host + "/library/nginx:latest"}, 201)
	e.expect(alice, "POST", "/api/v1/projects/svc/watches", map[string]any{"kind": "image", "upstream": "evil.example.com/x:1"}, 403)
	e.expect(alice, "POST", "/api/v1/projects/svc/watches", map[string]any{"kind": "image", "upstream": up.Host + "/x:latest", "policy": "semver"}, 400)
	e.expect(alice, "POST", "/api/v1/projects/svc/watches", map[string]any{"kind": "package", "format": "cargo", "name": "x"}, 400)
	e.expect(alice, "POST", "/api/v1/projects/svc/watches", map[string]any{"kind": "package", "format": "pypi", "name": "x", "upstream": "http://pypi.org"}, 400)
	e.expect(alice, "POST", "/api/v1/projects/svc/watches", map[string]any{"kind": "package", "format": "pypi", "name": "x", "upstream": "https://evil.example.com"}, 400)
	e.expect(alice, "POST", "/api/v1/projects/svc/watches", map[string]any{"kind": "package", "format": "pypi", "name": "requests", "current": "2.31.0"}, 201)
	e.expect(alice, "POST", "/api/v1/projects/svc/watches", map[string]any{"kind": "package", "format": "pypi", "name": "corelib", "upstream": "anchorage"}, 201)

	out := e.expect(bob, "GET", "/api/v1/projects/svc/watches", nil, 200)
	if !strings.Contains(out, `"upstream":"https://pypi.org"`) || !strings.Contains(out, `"can_manage":false`) || strings.Count(out, `"kind"`) != 4 {
		t.Fatalf("list %s", out)
	}
	// Check now: the newer tag is found.
	e.expect(bob, "POST", fmt.Sprintf("/api/v1/watches/%d/check", w.ID), nil, 403)
	out = e.expect(alice, "POST", fmt.Sprintf("/api/v1/watches/%d/check", w.ID), nil, 200)
	if !strings.Contains(out, `"new":"1.28"`) || !strings.Contains(out, `"new_version":"1.28"`) || !strings.Contains(out, `"notified":true`) {
		t.Fatalf("check %s", out)
	}
	out = e.expect(bob, "GET", "/api/v1/watches?kind=image&format=docker&name=nginx", nil, 200)
	if !strings.Contains(out, `"new_version":"1.28"`) || !strings.Contains(out, `"project":"svc"`) {
		t.Fatalf("find %s", out)
	}
	if out := e.expect(cred{}, "GET", "/api/v1/watches?kind=image&format=docker&name=nginx", nil, 200); strings.Contains(out, "svc") {
		t.Fatalf("private project's watch shown to anonymous: %s", out)
	}
	// Update and delete.
	e.expect(alice, "PUT", fmt.Sprintf("/api/v1/projects/svc/watches/%d", w.ID), map[string]any{"current": "1.28", "auto_import": true}, 200)
	got, _ := e.d.Store.GetWatch(context.Background(), w.ID)
	if got.Current != "1.28" || !got.AutoImport {
		t.Fatalf("%+v", got)
	}
	e.expect(alice, "PUT", fmt.Sprintf("/api/v1/projects/svc/watches/%d", w.ID), map[string]any{"current": "bad tag"}, 400)
	e.expect(bob, "DELETE", fmt.Sprintf("/api/v1/projects/svc/watches/%d", w.ID), nil, 403)
	e.expect(alice, "DELETE", fmt.Sprintf("/api/v1/projects/svc/watches/%d", w.ID), nil, 204)
	e.expect(alice, "DELETE", fmt.Sprintf("/api/v1/projects/svc/watches/%d", w.ID), nil, 404)
}

func TestOwnerAPI(t *testing.T) {
	e, _, _ := newUpstreamEnv(t)
	e.expect(alice, "PUT", "/api/v1/projects/svc/owner", map[string]any{"username": "alice"}, 403)
	e.expect(admin, "PUT", "/api/v1/projects/svc/owner", map[string]any{"username": "nobody"}, 400)
	e.expect(admin, "PUT", "/api/v1/projects/svc/owner", map[string]any{"username": "alice"}, 200)
	if out := e.expect(bob, "GET", "/api/v1/projects/svc/owner", nil, 200); !strings.Contains(out, `"username":"alice"`) {
		t.Fatalf("%s", out)
	}
	e.expect(admin, "PUT", "/api/v1/projects/svc/owner", map[string]any{"username": ""}, 200)
	if out := e.expect(bob, "GET", "/api/v1/projects/svc/owner", nil, 200); !strings.Contains(out, `"owner":null`) {
		t.Fatalf("%s", out)
	}
}
