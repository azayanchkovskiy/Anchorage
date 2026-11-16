// Package pkgtest provides a test environment for the package modules:
// in-memory store, FS blob storage, users/projects/robots with roles and a
// controllable pull policy, served by httptest behind auth middleware.
package pkgtest

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"anchorage/internal/app"
	"anchorage/internal/auth"
	"anchorage/internal/config"
	"anchorage/internal/storage"
	"anchorage/internal/store"
	"anchorage/internal/store/storetest"
)

// Users (username == password + "-pw").
const (
	Admin      = "admin"
	Maintainer = "maint"
	Developer  = "dev"
	Guest      = "guest"
	Outsider   = "outsider" // no membership
	Robot      = "robot$proj+ci"
	RobotPull  = "robot$proj+reader"
	Anonymous  = ""
)

// BlockPolicy blocks pulls of selected artifact IDs.
type BlockPolicy struct {
	mu      sync.Mutex
	blocked map[int64]bool
}

func (b *BlockPolicy) Block(id int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.blocked == nil {
		b.blocked = map[int64]bool{}
	}
	b.blocked[id] = true
}

func (b *BlockPolicy) CheckPull(_ context.Context, _ *store.Project, id int64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.blocked[id] {
		return fmt.Errorf("artifact %d: %w", id, app.ErrBlockedByPolicy)
	}
	return nil
}

type Env struct {
	T      testing.TB
	Store  *store.Store
	Blobs  storage.Driver
	Deps   *app.Deps
	Server *httptest.Server
	Policy *BlockPolicy
	// Private is project "proj"; Public is project "pub" (public, dev is developer).
	Private, Public *store.Project
	secrets         map[string]string
}

// New builds the environment; register installs the module under test.
func New(t testing.TB, register func(d *app.Deps, mux *http.ServeMux)) *Env {
	t.Helper()
	ctx := context.Background()
	st, err := storetest.Open(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	blobs, err := storage.NewFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	e := &Env{T: t, Store: st, Blobs: blobs, Policy: &BlockPolicy{}, secrets: map[string]string{}}
	e.Deps = &app.Deps{Config: cfg, Store: st, Blobs: blobs, Auth: auth.New(st), Scans: app.NoopScans{},
		Policy: e.Policy, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}

	mustUser := func(name string, admin bool) *store.User {
		h, err := bcrypt.GenerateFromPassword([]byte(name+"-pw"), bcrypt.MinCost)
		if err != nil {
			t.Fatal(err)
		}
		u := &store.User{Username: name, PasswordHash: string(h), IsAdmin: admin}
		if err := st.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
		e.secrets[name] = name + "-pw"
		return u
	}
	mustUser(Admin, true)
	maint := mustUser(Maintainer, false)
	dev := mustUser(Developer, false)
	guest := mustUser(Guest, false)
	mustUser(Outsider, false)

	e.Private = &store.Project{Name: "proj"}
	e.Public = &store.Project{Name: "pub", Public: true}
	for _, p := range []*store.Project{e.Private, e.Public} {
		if err := st.CreateProject(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range []struct {
		p    *store.Project
		u    *store.User
		role store.Role
	}{
		{e.Private, maint, store.RoleMaintainer},
		{e.Private, dev, store.RoleDeveloper},
		{e.Private, guest, store.RoleGuest},
		{e.Public, dev, store.RoleDeveloper},
	} {
		if err := st.SetMember(ctx, m.p.ID, m.u.ID, m.role); err != nil {
			t.Fatal(err)
		}
	}
	for name, actions := range map[string][]string{Robot: {"pull", "push"}, RobotPull: {"pull"}} {
		secret, hash := auth.NewRobotSecret()
		rb := &store.Robot{Name: name, ProjectID: &e.Private.ID, SecretHash: hash,
			Permissions: []store.RobotPermission{{Project: "proj", Actions: actions}}}
		if err := st.CreateRobot(ctx, rb); err != nil {
			t.Fatal(err)
		}
		e.secrets[name] = secret
	}

	mux := http.NewServeMux()
	register(e.Deps, mux)
	e.Server = httptest.NewServer(e.Deps.Auth.Middleware(mux))
	t.Cleanup(e.Server.Close)
	cfg.ExternalURL = e.Server.URL
	return e
}

// Secret returns the password / robot secret of a test principal.
func (e *Env) Secret(user string) string { return e.secrets[user] }

// SetQuota updates a project's quota.
func (e *Env) SetQuota(p *store.Project, bytes int64) {
	p.QuotaBytes = bytes
	if err := e.Store.UpdateProject(context.Background(), p); err != nil {
		e.T.Fatal(err)
	}
}

// Response is a fully read HTTP response.
type Response struct {
	*http.Response
	Body []byte
}

func (r *Response) String() string { return string(r.Body) }

// Do performs a request as user ("" = anonymous). headers are key, value pairs.
func (e *Env) Do(method, path, user string, body io.Reader, headers ...string) *Response {
	e.T.Helper()
	u := path
	if !strings.HasPrefix(path, "http") {
		u = e.Server.URL + path
	}
	req, err := http.NewRequest(method, u, body)
	if err != nil {
		e.T.Fatal(err)
	}
	if user != "" {
		req.SetBasicAuth(user, e.secrets[user])
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		e.T.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		e.T.Fatal(err)
	}
	return &Response{Response: resp, Body: b}
}

// Expect fails the test if the status differs.
func (e *Env) Expect(r *Response, status int, what string) {
	e.T.Helper()
	if r.StatusCode != status {
		e.T.Fatalf("%s: status %d, want %d; body: %s", what, r.StatusCode, status, r.Body)
	}
}

// ExpectHiddenProject checks that a request to the private project "proj"
// and to a non-existent project are indistinguishable for callers who
// cannot see "proj": anonymous callers get 401 + Basic challenge for both,
// the outsider (authenticated, no membership) gets 404 for both.
// path maps a project name to the request path; body (may be nil) returns
// a fresh request body per call.
func (e *Env) ExpectHiddenProject(method string, path func(project string) string, body func() io.Reader, headers ...string) {
	e.T.Helper()
	do := func(project, user string) *Response {
		var b io.Reader
		if body != nil {
			b = body()
		}
		return e.Do(method, path(project), user, b, headers...)
	}
	for _, project := range []string{"proj", "no-such-project"} {
		r := do(project, Anonymous)
		e.Expect(r, http.StatusUnauthorized, "anonymous "+method+" "+path(project))
		if !strings.HasPrefix(r.Header.Get("WWW-Authenticate"), "Basic") {
			e.T.Fatalf("anonymous %s %s: missing Basic challenge", method, path(project))
		}
		e.Expect(do(project, Outsider), http.StatusNotFound, "outsider "+method+" "+path(project))
	}
	// Members who can see the project but lack the action still get 403;
	// a missing project is 404 for them as well.
	e.Expect(do("no-such-project", Guest), http.StatusNotFound, "guest "+method+" missing project")
}
