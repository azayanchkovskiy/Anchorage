package server_test

// Round 15: security regression suite (SecOps / DevSecOps). Every check is
// an automated test against the fully assembled server:
//
//   - the authorization matrix over EVERY registered route (enumerated
//     from the mux registration code with go/ast): anonymous callers, a
//     signed-in user without memberships and a robot of another project
//     never get data of a private project and never change anything;
//   - deleted users, disabled / expired robots and users of disabled
//     identity providers are refused;
//   - path traversal payloads, oversized bodies and headers, slow headers;
//   - XSS: stored payloads are escaped, defensive headers on every
//     response, no HTML sinks in the web UI scripts;
//   - SSRF targets refused at dial time;
//   - CSRF and open-redirect payloads;
//   - brute force (per user, per IP, per user name across IPs, every
//     password path) and request rate limits with Retry-After.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"anchorage/internal/auth"
	"anchorage/internal/config"
	"anchorage/internal/server"
	"anchorage/internal/upstream"
)

// ---------- route enumeration ----------

// route is one registered mux pattern.
type route struct {
	Method, Path string
	Src          string // file:line of the registration
}

// discoverRoutes parses every non-test Go file below internal/ and
// evaluates the pattern argument of each mux.Handle / mux.HandleFunc call:
// string literals, constants, local variables assigned from literals and
// range variables over string slices, joined with "+".
func discoverRoutes(t *testing.T) []route {
	t.Helper()
	root := filepath.Join("..")
	fset := token.NewFileSet()
	var out []route
	var unresolved []string
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		consts := map[string][]string{}
		for _, d := range f.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || (gd.Tok != token.CONST && gd.Tok != token.VAR) {
				continue
			}
			for _, sp := range gd.Specs {
				vs := sp.(*ast.ValueSpec)
				for i, n := range vs.Names {
					if i < len(vs.Values) {
						if v := evalStr(vs.Values[i], consts); v != nil {
							consts[n.Name] = v
						}
					}
				}
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			fd, ok := n.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				return true
			}
			env := map[string][]string{}
			for k, v := range consts {
				env[k] = v
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.DeclStmt:
					if gd, ok := x.Decl.(*ast.GenDecl); ok {
						for _, sp := range gd.Specs {
							if vs, ok := sp.(*ast.ValueSpec); ok {
								for i, id := range vs.Names {
									if i < len(vs.Values) {
										if v := evalStr(vs.Values[i], env); v != nil {
											env[id.Name] = v
										}
									}
								}
							}
						}
					}
				case *ast.AssignStmt:
					for i, l := range x.Lhs {
						if id, ok := l.(*ast.Ident); ok && i < len(x.Rhs) {
							if v := evalStr(x.Rhs[i], env); v != nil {
								env[id.Name] = v
							}
						}
					}
				case *ast.RangeStmt:
					if id, ok := x.Value.(*ast.Ident); ok {
						if cl, ok := x.X.(*ast.CompositeLit); ok {
							var vals []string
							for _, el := range cl.Elts {
								if v := evalStr(el, env); v != nil {
									vals = append(vals, v...)
								}
							}
							if len(vals) > 0 {
								env[id.Name] = vals
							}
						}
					}
				case *ast.CallExpr:
					sel, ok := x.Fun.(*ast.SelectorExpr)
					if !ok || (sel.Sel.Name != "HandleFunc" && sel.Sel.Name != "Handle") || len(x.Args) != 2 {
						return true
					}
					if id, ok := sel.X.(*ast.Ident); !ok || id.Name != "mux" {
						return true
					}
					pos := fset.Position(x.Pos())
					src := fmt.Sprintf("%s:%d", filepath.ToSlash(pos.Filename), pos.Line)
					vals := evalStr(x.Args[0], env)
					if vals == nil {
						unresolved = append(unresolved, src)
						return true
					}
					for _, v := range vals {
						m, p, ok := strings.Cut(v, " ")
						if !ok {
							m, p = "*", v
						}
						out = append(out, route{m, p, src})
					}
				}
				return true
			})
			return false
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(unresolved) > 0 {
		t.Fatalf("route patterns that the security suite cannot evaluate (extend evalStr or use literals): %v", unresolved)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path+out[i].Method < out[j].Path+out[j].Method })
	return out
}

func evalStr(e ast.Expr, env map[string][]string) []string {
	switch x := e.(type) {
	case *ast.BasicLit:
		if x.Kind != token.STRING {
			return nil
		}
		s, err := strconv.Unquote(x.Value)
		if err != nil {
			return nil
		}
		return []string{s}
	case *ast.Ident:
		return env[x.Name]
	case *ast.ParenExpr:
		return evalStr(x.X, env)
	case *ast.SelectorExpr:
		if id, ok := x.X.(*ast.Ident); ok && id.Name == "http" && strings.HasPrefix(x.Sel.Name, "Method") {
			return []string{strings.ToUpper(strings.TrimPrefix(x.Sel.Name, "Method"))}
		}
		return nil
	case *ast.BinaryExpr:
		if x.Op != token.ADD {
			return nil
		}
		l, r := evalStr(x.X, env), evalStr(x.Y, env)
		if l == nil || r == nil {
			return nil
		}
		var out []string
		for _, a := range l {
			for _, b := range r {
				out = append(out, a+b)
			}
		}
		return out
	}
	return nil
}

func TestR15RouteDiscovery(t *testing.T) {
	routes := discoverRoutes(t)
	api := 0
	seen := map[string]bool{}
	for _, r := range routes {
		if strings.HasPrefix(r.Path, "/api/v1/") {
			api++
		}
		seen[r.Method+" "+r.Path] = true
	}
	if api < 100 {
		t.Fatalf("only %d /api/v1 routes discovered", api)
	}
	for _, want := range []string{"GET /api/v1/projects/{name}", "POST /api/v1/admin/storage/test", "POST /repository/pypi/{project}/{$}",
		"PUT /repository/npm/{project}/{rest...}", "* /v2/", "GET /api/v1/auth/oidc/{id}/callback"} {
		if !seen[want] {
			t.Errorf("route %q not discovered", want)
		}
	}
}

// ---------- fixture ----------

const (
	secProject = "zsecret" // private project with data
	secPkg     = "zsecretpkg"
	secImage   = "zsecretimg"
)

type secFixture struct {
	*r2env
	mallory   string // plain user, no memberships
	otherBot  string // robot of project zother
	artifact  int64  // pypi artifact in zsecret
	robotID   int64  // robot of zsecret
	sysRobot  int64  // system robot with access to zsecret
	userID    int64  // member of zsecret
	groupID   int64
	digest    string // manifest digest in zsecret
	sentinels []string
}

func newSecFixture(t *testing.T, mut func(*config.Config)) *secFixture {
	t.Helper()
	e := newR2(t, func(c *config.Config) {
		c.UI.AnonymousBrowse = false // the production default
		if mut != nil {
			mut(c)
		}
	})
	f := &secFixture{r2env: e}
	e.expect(e.json("POST", "/api/v1/groups", r2adm, map[string]any{"name": "zsecretgroup"}), 201, "group")
	var grp struct{ ID int64 }
	r := e.expect(e.do("GET", "/api/v1/groups", r2adm, nil), 200, "groups")
	var groups struct {
		Items []struct {
			ID   int64
			Name string
		}
	}
	if json.Unmarshal(r.Body, &groups) == nil {
		for _, g := range groups.Items {
			if g.Name == "zsecretgroup" {
				grp.ID = g.ID
			}
		}
	}
	f.groupID = max(grp.ID, 1)
	e.expect(e.json("POST", "/api/v1/projects", r2adm, map[string]any{"name": secProject}), 201, "secret project")
	e.expect(e.json("POST", "/api/v1/projects", r2adm, map[string]any{"name": "zother"}), 201, "other project")
	var u struct{ ID int64 }
	e.expect(e.json("POST", "/api/v1/users", r2adm, map[string]any{"username": "zsecretmember", "password": "Memberpass123"}), 201, "member").JSON(t, &u)
	f.userID = u.ID
	e.expect(e.json("POST", "/api/v1/projects/"+secProject+"/members", r2adm, map[string]any{"user_id": u.ID, "role": "developer"}), 201, "add member")
	e.expect(e.json("POST", "/api/v1/users", r2adm, map[string]any{"username": "mallory", "password": "Mallorypass123"}), 201, "mallory")
	f.mallory = "mallory:Mallorypass123"

	var rb struct {
		ID           int64
		Name, Secret string
	}
	e.expect(e.json("POST", "/api/v1/projects/"+secProject+"/robots", r2adm, map[string]any{"name": "ci", "permissions": []any{
		map[string]any{"project": secProject, "actions": []string{"pull", "push"}}}}), 201, "secret robot").JSON(t, &rb)
	f.robotID = rb.ID
	secretRobot := rb.Name
	e.expect(e.json("POST", "/api/v1/projects/zother/robots", r2adm, map[string]any{"name": "ci", "permissions": []any{
		map[string]any{"project": "zother", "actions": []string{"read", "pull", "push", "delete", "scan"}}}}), 201, "other robot").JSON(t, &rb)
	f.otherBot = rb.Name + ":" + rb.Secret
	e.expect(e.json("POST", "/api/v1/robots", r2adm, map[string]any{"name": "zsys", "permissions": []any{
		map[string]any{"project": secProject, "actions": []string{"pull"}}}}), 201, "system robot").JSON(t, &rb)
	f.sysRobot = rb.ID

	// a PyPI package and a docker image in the secret project
	b, ct := pypiUpload(secPkg, "1.0.0", secPkg+"-1.0.0.tar.gz", []byte("secret package content"))
	e.expect(e.do("POST", "/repository/pypi/"+secProject+"/", r2adm, b, "Content-Type", ct), 200, "pypi upload")
	cfgBlob, layer := []byte(`{"architecture":"amd64","os":"linux"}`), []byte("secret layer content")
	e.expect(e.pushBlobMonolithic(secProject+"/"+secImage, r2adm, cfgBlob), 201, "config blob")
	e.expect(e.pushBlobMonolithic(secProject+"/"+secImage, r2adm, layer), 201, "layer blob")
	man := imageManifest(cfgBlob, layer)
	e.expect(e.do("PUT", "/v2/"+secProject+"/"+secImage+"/manifests/v1", r2adm, bytes.NewReader(man),
		"Content-Type", "application/vnd.oci.image.manifest.v1+json"), 201, "manifest")
	f.digest = digestOf(man)
	var arts struct{ Items []artifactItem }
	e.expect(e.do("GET", "/api/v1/projects/"+secProject+"/artifacts?format=pypi", r2adm, nil), 200, "artifacts").JSON(t, &arts)
	if len(arts.Items) != 1 {
		t.Fatalf("artifacts: %+v", arts)
	}
	f.artifact = arts.Items[0].ID
	f.sentinels = []string{secPkg, secImage, f.digest, digestOf(layer), "secret layer content", "secret package content",
		secretRobot, "zsecretmember", "zsecretgroup", "$2a$", "secret_hash", "password_hash"}
	return f
}

// fill substitutes the wildcards of a route pattern with values that point
// at the secret project's objects.
func (f *secFixture) fill(r route) string {
	p := strings.TrimSuffix(r.Path, "{$}")
	id := func(name string) string {
		switch {
		case strings.HasPrefix(r.Path, "/api/v1/artifacts/"):
			return strconv.FormatInt(f.artifact, 10)
		case strings.Contains(r.Path, "/robots/{id}") && strings.HasPrefix(r.Path, "/api/v1/projects/"):
			return strconv.FormatInt(f.robotID, 10)
		case strings.HasPrefix(r.Path, "/api/v1/robots/"):
			return strconv.FormatInt(f.sysRobot, 10)
		case strings.HasPrefix(r.Path, "/api/v1/users/"):
			return strconv.FormatInt(f.userID, 10)
		case strings.HasPrefix(r.Path, "/api/v1/groups/"):
			return strconv.FormatInt(f.groupID, 10)
		}
		return "1"
	}
	re := regexp.MustCompile(`\{([a-z_]+)(\.\.\.)?\}`)
	return re.ReplaceAllStringFunc(p, func(m string) string {
		name := strings.Trim(m, "{}.")
		switch name {
		case "name", "project":
			return secProject
		case "id", "user_id":
			return id(name)
		case "repo":
			return secImage
		case "vendor":
			return "acme"
		case "package", "file", "filename":
			return secPkg + ".zip"
		case "version":
			return "1.0.0"
		case "slug":
			return "guide"
		case "path":
			return "example.com/" + secPkg + "/@v/list"
		case "rest":
			return secPkg
		}
		return "x"
	})
}

// selfService lists mutating routes a signed-in user may legitimately call
// successfully on their own account.
var selfService = map[string]bool{
	"POST /api/v1/auth/logout":     true,
	"POST /api/v1/me/cli-secret":   true,
	"DELETE /api/v1/me/cli-secret": true,
	"PUT /api/v1/me/language":      true,
}

// leaks lists what a response to a low-privileged caller reveals of the
// secret project.
func (f *secFixture) leaks(path string, res *resp) []string {
	var out []string
	if res.Status == http.StatusInternalServerError {
		out = append(out, "500 "+string(res.Body))
	}
	body := strings.ToLower(string(res.Body))
	for _, s := range f.sentinels {
		if strings.Contains(body, strings.ToLower(s)) {
			out = append(out, fmt.Sprintf("leaks %q", s))
		}
	}
	if !strings.Contains(path, secProject) && strings.Contains(body, secProject) {
		out = append(out, "names the secret project")
	}
	return out
}

// checkNoLeak fails when a response to a low-privileged caller carries data
// of the secret project.
func (f *secFixture) checkNoLeak(t *testing.T, who, method, path string, res *resp) {
	t.Helper()
	for _, l := range f.leaks(path, res) {
		t.Errorf("%s %s %s: %d %s: %.300s", who, method, path, res.Status, l, res.Body)
	}
}

// TestR15AuthorizationMatrixAllRoutes calls every registered route as an
// anonymous caller, as a user without memberships and as a robot of another
// project, with the wildcards pointing at a private project's objects.
func TestR15AuthorizationMatrixAllRoutes(t *testing.T) {
	// Request limits off: the matrix sends hundreds of requests from one
	// IP (TestR15RateLimits covers the limits).
	f := newSecFixture(t, func(c *config.Config) { off := false; c.Limits.Enabled = &off })
	routes := discoverRoutes(t)
	// The docker module registers a catch-all; enumerate its API.
	dockerPaths := []route{
		{"GET", "/v2/_catalog", "docker"}, {"GET", "/v2/" + secProject + "/" + secImage + "/tags/list", "docker"},
		{"GET", "/v2/" + secProject + "/" + secImage + "/manifests/v1", "docker"},
		{"HEAD", "/v2/" + secProject + "/" + secImage + "/manifests/v1", "docker"},
		{"GET", "/v2/" + secProject + "/" + secImage + "/manifests/" + f.digest, "docker"},
		{"GET", "/v2/" + secProject + "/" + secImage + "/referrers/" + f.digest, "docker"},
		{"DELETE", "/v2/" + secProject + "/" + secImage + "/manifests/v1", "docker"},
		{"PUT", "/v2/" + secProject + "/" + secImage + "/manifests/v2", "docker"},
		{"POST", "/v2/" + secProject + "/" + secImage + "/blobs/uploads/", "docker"},
		{"POST", "/v2/" + secProject + "/other/blobs/uploads/?mount=" + f.digest + "&from=" + secProject + "/" + secImage, "docker"},
	}
	// positive control: the leak detector fires on a member's view
	if len(f.leaks("/api/v1/search", f.do("GET", "/api/v1/search?q="+secPkg, "zsecretmember:Memberpass123", nil))) == 0 {
		t.Fatal("leak detector does not see the secret project's data in a member's search")
	}
	type caller struct{ name, creds string }
	callers := []caller{{"anonymous", ""}, {"mallory", f.mallory}, {"other-robot", f.otherBot}}
	statuses := map[int]int{}
	n := 0
	for _, rt := range append(routes, dockerPaths...) {
		if rt.Path == "/v2/" || rt.Path == "/v2" || rt.Path == "/repository/" {
			continue // catch-alls, covered by dockerPaths and the package routes
		}
		methods := []string{rt.Method}
		if rt.Method == "*" {
			methods = []string{"GET"}
		}
		path := rt.Path
		if rt.Src != "docker" {
			path = f.fill(rt)
		}
		for _, m := range methods {
			for _, c := range callers {
				var body io.Reader
				hdr := []string{}
				if m == "POST" || m == "PUT" || m == "PATCH" {
					body = strings.NewReader(`{}`)
					hdr = append(hdr, "Content-Type", "application/json")
				}
				res := f.do(m, path, c.creds, body, hdr...)
				n++
				statuses[res.Status]++
				if res.Status == 429 {
					t.Fatalf("%s %s %s throttled: the matrix must not hit the request limits", c.name, m, path)
				}
				f.checkNoLeak(t, c.name, m, path, res)
				key := rt.Method + " " + rt.Path
				mutating := m != "GET" && m != "HEAD"
				if mutating && res.Status >= 200 && res.Status < 300 {
					if !(c.creds != "" && c.name == "mallory" && selfService[key]) && !(key == "POST /api/v1/auth/logout") {
						t.Errorf("%s %s %s (%s): %d — a low-privileged caller changed something: %.200s", c.name, m, path, rt.Src, res.Status, res.Body)
					}
				}
				// anonymous callers of the web panel API need a login
				if c.creds == "" && strings.HasPrefix(path, "/api/v1/") && !strings.HasPrefix(path, "/api/v1/auth/") &&
					path != "/api/v1/systeminfo" && res.Status != 401 && res.Status != 405 {
					t.Errorf("anonymous %s %s: %d, want 401 (login required)", m, path, res.Status)
				}
			}
		}
	}
	t.Logf("authorization matrix: %d requests over %d routes, statuses %v", n, len(routes)+len(dockerPaths), statuses)

	// nothing of the secret project was changed
	f.expect(f.do("GET", "/api/v1/projects/"+secProject, r2adm, nil), 200, "secret project still there")
	f.expect(f.do("GET", "/api/v1/artifacts/"+strconv.FormatInt(f.artifact, 10), r2adm, nil), 200, "secret artifact still there")
	f.expect(f.do("GET", "/v2/"+secProject+"/"+secImage+"/manifests/v1", r2adm, nil, "Accept", "application/vnd.oci.image.manifest.v1+json"), 200, "secret manifest still there")
	f.expect(f.do("GET", "/api/v1/projects/"+secProject+"/robots/"+strconv.FormatInt(f.robotID, 10), r2adm, nil), 200, "secret robot still there")
}

// Search, catalog, ecosystems, stats and the anonymous system information
// never reveal the private project to the low-privileged callers, also with
// anonymous browsing enabled.
func TestR15InfoLeaksToLowPrivileged(t *testing.T) {
	f := newSecFixture(t, func(c *config.Config) { c.UI.AnonymousBrowse = true })
	for _, c := range []string{"", f.mallory, f.otherBot} {
		for _, p := range []string{"/api/v1/search?q=zsecret", "/api/v1/search?q=" + secPkg, "/v2/_catalog", "/api/v1/projects",
			"/api/v1/ecosystems", "/api/v1/ecosystems/python/packages", "/api/v1/ecosystems/python/packages/" + secPkg,
			"/api/v1/stats/overview", "/api/v1/watches?kind=image&format=docker&name=" + secImage, "/api/v1/groups",
			"/api/v1/reports/vulnerabilities", "/api/v1/audit", "/repository/pypi/" + secProject + "/simple/"} {
			res := f.do("GET", p, c, nil)
			f.checkNoLeak(t, "caller "+strings.SplitN(c, ":", 2)[0], "GET", p, res)
		}
	}
	// the anonymous login window gets only what it needs
	e := newSecFixture(t, nil)
	var info map[string]any
	e.expect(e.do("GET", "/api/v1/systeminfo", "", nil), 200, "systeminfo").JSON(t, &info)
	for _, k := range []string{"version", "external_url", "storage_driver", "import_allowed_registries"} {
		if _, ok := info[k]; ok {
			t.Errorf("anonymous systeminfo reveals %q: %v", k, info)
		}
	}
}

// Deleted users, disabled and expired robots are refused everywhere.
func TestR15RevokedCredentials(t *testing.T) {
	f := newSecFixture(t, nil)
	var u struct{ ID int64 }
	f.expect(f.json("POST", "/api/v1/users", r2adm, map[string]any{"username": "eve", "password": "Evepass12345"}), 201, "eve").JSON(t, &u)
	f.expect(f.json("POST", "/api/v1/projects/"+secProject+"/members", r2adm, map[string]any{"user_id": u.ID, "role": "maintainer"}), 201, "member")
	f.expect(f.do("GET", "/v2/"+secProject+"/"+secImage+"/tags/list", "eve:Evepass12345", nil), 200, "eve can pull")
	f.expect(f.do("DELETE", "/api/v1/users/"+strconv.FormatInt(u.ID, 10), r2adm, nil), 204, "delete eve")
	for _, p := range []string{"/v2/" + secProject + "/" + secImage + "/tags/list", "/api/v1/projects/" + secProject, "/repository/pypi/" + secProject + "/simple/"} {
		f.expect(f.do("GET", p, "eve:Evepass12345", nil), 401, "deleted user "+p)
	}

	var rb struct {
		ID           int64
		Name, Secret string
	}
	f.expect(f.json("POST", "/api/v1/projects/"+secProject+"/robots", r2adm, map[string]any{"name": "temp", "permissions": []any{
		map[string]any{"project": secProject, "actions": []string{"pull"}}}}), 201, "robot").JSON(t, &rb)
	creds := rb.Name + ":" + rb.Secret
	f.expect(f.do("GET", "/v2/"+secProject+"/"+secImage+"/tags/list", creds, nil), 200, "robot pulls")
	f.expect(f.json("PUT", "/api/v1/projects/"+secProject+"/robots/"+strconv.FormatInt(rb.ID, 10), r2adm, map[string]any{"disabled": true}), 200, "disable")
	f.expect(f.do("GET", "/v2/"+secProject+"/"+secImage+"/tags/list", creds, nil), 401, "disabled robot")

	// an expired robot (expiry set in the database)
	ctx := context.Background()
	rob, err := f.st.GetRobotByName(ctx, rb.Name)
	if err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Hour)
	rob.Disabled, rob.ExpiresAt = false, &past
	if err := f.st.UpdateRobot(ctx, rob); err != nil {
		t.Fatal(err)
	}
	f.srv.Deps.Auth.InvalidateCache()
	f.expect(f.do("GET", "/v2/"+secProject+"/"+secImage+"/tags/list", creds, nil), 401, "expired robot")
	// a deleted project's robot
	f.expect(f.do("DELETE", "/api/v1/projects/zother", r2adm, nil), 204, "delete other project")
	f.expect(f.do("GET", "/v2/", f.otherBot, nil), 401, "robot of a deleted project")
}

// ---------- traversal ----------

func TestR15PathTraversal(t *testing.T) {
	f := newSecFixture(t, func(c *config.Config) { c.UI.AnonymousBrowse = true })
	payloads := []string{
		"/repository/pypi/" + secProject + "/packages/../../../../etc/passwd",
		"/repository/pypi/" + secProject + "/packages/%2e%2e/%2e%2e/%2e%2e/etc/passwd",
		"/repository/pypi/" + secProject + "/packages/" + secPkg + "/1.0.0/..%2f..%2f..%2fsecret.key",
		"/repository/pypi/zother/packages/" + secPkg + "/1.0.0/..%2f..%2f" + secProject + "%2f" + secPkg + "%2f1.0.0%2f" + secPkg + "-1.0.0.tar.gz",
		"/repository/npm/" + secProject + "/@scope%2f..%2f..%2fetc",
		"/repository/npm/" + secProject + "/..%2f..%2fsecret.key",
		"/repository/go/" + secProject + "/example.com/../../../etc/@v/list",
		"/repository/go/" + secProject + "/example.com/%2e%2e/x/@v/v1.0.0.zip",
		"/repository/composer/" + secProject + "/dist/../../x/y.zip",
		"/repository/composer/" + secProject + "/p2/..%2f..%2f/x.json",
		"/v2/zother/../" + secProject + "/" + secImage + "/manifests/v1",
		"/v2/zother/x/blobs/sha256:..%2f..%2f..%2fsecret.key",
		"/v2/zother/x/blobs/sha256%3a" + strings.Repeat("0", 64) + "%2f..%2f..",
		"/ui/static/../../../go.mod",
		"/ui/static/%2e%2e/%2e%2e/ui.go",
		"/ui/static/..%2fui.go",
		"/ui/docs/..%2fREVIEW",
		"/ui/docs/../../PLAN",
		"/ui/docs/%2e%2e%2fPLAN",
		"/ui/docs/REVIEW",
		"/ui/docs/SECURITY_REVIEW",
	}
	markers := []string{"root:x:0", "module anchorage", "package ui", "secret layer content", "secret package content", "# Anchorage — отчёт", "# PLAN"}
	for _, p := range payloads {
		for _, c := range []string{"", f.otherBot} {
			res := f.do("GET", p, c, nil)
			if res.Status == 200 || res.Status >= 500 {
				t.Errorf("GET %s (%q): %d %.200s", p, strings.SplitN(c, ":", 2)[0], res.Status, res.Body)
			}
			for _, m := range markers {
				if strings.Contains(string(res.Body), m) {
					t.Errorf("GET %s: leaks %q", p, m)
				}
			}
		}
	}
	// uploads with traversal names never store a file outside the package:
	// multipart reduces the file name to its base name, and the storage
	// key is validated
	b, ct := pypiUpload("evil", "1.0", "../../../evil-1.0.tar.gz", []byte("x"))
	if res := f.do("POST", "/repository/pypi/zother/", f.otherBot, b, "Content-Type", ct); res.Status >= 500 {
		t.Errorf("pypi traversal filename: %d", res.Status)
	}
	if r := f.do("GET", "/repository/pypi/zother/simple/evil/", r2adm, nil, "Accept", "text/html"); bytes.Contains(r.Body, []byte("../../../")) || bytes.Contains(r.Body, []byte("%2e%2e")) {
		t.Errorf("stored traversal file name: %s", r.Body)
	}
	for _, p := range []string{"/repository/go/zother/example.com/../x/@v/v1.0.0.zip", "/repository/go/zother/example.com/%2e%2e/x/@v/v1.0.0.zip"} {
		res := f.do("PUT", p, f.otherBot, bytes.NewReader(zipOf(t, map[string]string{"a": "b"})))
		if res.Status != 400 && res.Status != 404 && res.Status != 307 && res.Status != 308 {
			t.Errorf("go traversal module path %s: %d", p, res.Status)
		}
	}
	for _, name := range []string{"@scope%2f..%2f..%2fx", "..%2fx", "%2e%2e"} {
		res := f.do("PUT", "/repository/npm/zother/"+name, f.otherBot, strings.NewReader(`{}`), "Content-Type", "application/json")
		if res.Status < 400 || res.Status >= 500 {
			t.Errorf("npm publish %s: %d", name, res.Status)
		}
	}
}

// ---------- size limits and slow clients ----------

func TestR15OversizedBodiesAndHeaders(t *testing.T) {
	f := newSecFixture(t, nil)
	big := bytes.Repeat([]byte("a"), 2<<20)
	body := append([]byte(`{"name":"`), append(big, []byte(`"}`)...)...)
	f.expect(f.do("POST", "/api/v1/projects", r2adm, bytes.NewReader(body), "Content-Type", "application/json"), 413, "API JSON body > 1 MiB")
	f.expect(f.do("POST", "/api/v1/auth/login", "", bytes.NewReader(body), "Content-Type", "application/json"), 413, "login body > 1 MiB")
	man := append([]byte(`{"schemaVersion":2,"x":"`), append(bytes.Repeat([]byte("a"), 5<<20), []byte(`"}`)...)...)
	f.expect(f.do("PUT", "/v2/"+secProject+"/"+secImage+"/manifests/big", r2adm, bytes.NewReader(man),
		"Content-Type", "application/vnd.oci.image.manifest.v1+json"), 413, "manifest > 4 MiB")
}

// newListener serves h with server.HTTPServer (the production timeouts and
// header limits) on a random loopback port.
func newListener(t *testing.T, cfg *config.Config, h http.Handler) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hs := server.HTTPServer(cfg, h)
	go hs.Serve(ln)
	t.Cleanup(func() { hs.Close() })
	return ln.Addr().String()
}

func TestR15HeaderLimitsAndSlowloris(t *testing.T) {
	cfg := config.Default()
	cfg.Server.ReadHeaderTimeout = "500ms"
	addr := newListener(t, cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	if hs := server.HTTPServer(config.Default(), nil); hs.ReadHeaderTimeout != config.DefaultReadHeaderTimeout ||
		hs.MaxHeaderBytes != config.DefaultMaxHeaderBytes || hs.IdleTimeout != config.DefaultIdleTimeout {
		t.Fatalf("defaults: %+v", hs)
	}
	// oversized headers: 431
	req, _ := http.NewRequest("GET", "http://"+addr+"/", nil)
	req.Header.Set("X-Big", strings.Repeat("a", 200<<10))
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("200 KiB header: %d", res.StatusCode)
	}
	// slowloris: incomplete headers are cut after read_header_timeout
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: x\r\nX-Slow: ")
	start := time.Now()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = bufio.NewReader(c).ReadString('\n')
	if el := time.Since(start); el > 3*time.Second {
		t.Fatalf("slow headers kept the connection open for %v (err %v)", el, err)
	}
}

// ---------- XSS and headers ----------

func TestR15XSSAndSecurityHeaders(t *testing.T) {
	f := newSecFixture(t, nil)
	xss := `<script>alert(1)</script><img src=x onerror=alert(1)>`
	f.expect(f.json("PUT", "/api/v1/projects/"+secProject, r2adm, map[string]any{"description": xss}), 200, "description")
	r := f.expect(f.do("GET", "/api/v1/projects/"+secProject, r2adm, nil), 200, "get")
	if bytes.Contains(r.Body, []byte("<script>")) || !bytes.Contains(r.Body, []byte(`\u003cscript\u003e`)) {
		t.Fatalf("description not stored JSON-escaped: %s", r.Body)
	}
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("API content type %q", ct)
	}
	// a package summary with markup is escaped in the PyPI HTML index
	b, ct := pypiUpload("xsspkg", "1.0", "xsspkg-1.0.tar.gz", []byte("x"))
	f.expect(f.do("POST", "/repository/pypi/"+secProject+"/", r2adm, b, "Content-Type", ct), 200, "upload")
	r = f.expect(f.do("GET", "/repository/pypi/"+secProject+"/simple/xsspkg/", r2adm, nil, "Accept", "text/html"), 200, "simple")
	if bytes.Contains(r.Body, []byte("<script")) {
		t.Fatalf("script in simple index: %s", r.Body)
	}
	// defensive headers on every family of responses
	for _, p := range []string{"/v2/", "/api/v1/projects", "/repository/pypi/" + secProject + "/simple/xsspkg/",
		"/repository/pypi/" + secProject + "/packages/xsspkg/1.0/xsspkg-1.0.tar.gz", "/api/v1/nope", "/ui/", "/"} {
		res := f.do("GET", p, r2adm, nil)
		if res.Header.Get("X-Content-Type-Options") != "nosniff" || res.Header.Get("X-Frame-Options") != "DENY" {
			t.Errorf("%s: missing nosniff / X-Frame-Options: %v", p, res.Header)
		}
		csp := res.Header.Get("Content-Security-Policy")
		if p == "/" || p == "/ui/" {
			if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "'unsafe-eval'") ||
				strings.Contains(strings.SplitN(csp[strings.Index(csp, "script-src"):], ";", 2)[0], "'unsafe-inline'") {
				t.Errorf("%s: weak CSP %q", p, csp)
			}
		} else if !strings.Contains(csp, "sandbox") || !strings.Contains(csp, "default-src 'none'") {
			t.Errorf("%s: data response without sandbox CSP: %q", p, csp)
		}
	}
}

// The web UI builds the DOM with textContent / createElement only: no HTML
// sinks and no dynamic code in its scripts.
func TestR15UIScriptsHaveNoHTMLSinks(t *testing.T) {
	sinks := regexp.MustCompile(`\.innerHTML\b|\.outerHTML\b|insertAdjacentHTML|document\.write|\beval\(|new Function\(|\.srcdoc\b|setTimeout\(\s*['"]|setInterval\(\s*['"]`)
	files, _ := filepath.Glob("../ui/static/*.js")
	if len(files) < 3 {
		t.Fatalf("UI scripts not found: %v", files)
	}
	for _, fn := range files {
		b, err := os.ReadFile(fn)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			if sinks.MatchString(line) {
				t.Errorf("%s:%d: HTML / code sink: %s", fn, i+1, strings.TrimSpace(line))
			}
		}
	}
	idx, err := os.ReadFile("../ui/static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	if regexp.MustCompile(`<script(?:\s[^>]*)?>\s*[^<\s]`).Match(idx) || regexp.MustCompile(`\son[a-z]+\s*=`).Match(idx) {
		t.Fatal("inline script or event handler in index.html (CSP script-src 'self')")
	}
}

// ---------- SSRF ----------

func TestR15SSRFTargetsRefused(t *testing.T) {
	f := newSecFixture(t, nil)
	targets := []string{"http://127.0.0.1:8080/x", "http://169.254.169.254/latest/meta-data/", "http://[::1]/x", "http://10.1.2.3/x",
		"http://[::ffff:127.0.0.1]/x", "http://0.0.0.0/x", "http://localhost/x", "http://100.64.0.1/x", "http://[fd00::1]/x",
	}
	// (decimal / hex spellings such as http://2130706433/ are not IP
	// literals for Go: they would be DNS names, and whatever they resolve
	// to passes the same dial-time check; not sent to keep the test offline)
	for _, u := range targets {
		res := f.json("POST", "/api/v1/projects/"+secProject+"/notifications/channels", r2adm, map[string]any{
			"type": "webhook", "name": "h", "config": map[string]any{"url": u}})
		if res.Status != 400 {
			t.Errorf("webhook %s: %d %s", u, res.Status, res.Body)
		}
	}
	// project proxies may only point at allow-listed hosts
	for _, u := range []string{"http://127.0.0.1:9/", "https://169.254.169.254/", "https://evil.example/"} {
		if res := f.json("PUT", "/api/v1/projects/"+secProject, r2adm, map[string]any{"composer_proxy_url": u}); res.Status != 400 {
			t.Errorf("composer proxy %s: %d", u, res.Status)
		}
		if res := f.json("PUT", "/api/v1/projects/"+secProject, r2adm, map[string]any{"npm_proxy_url": u}); res.Status != 400 {
			t.Errorf("npm proxy %s: %d", u, res.Status)
		}
	}
	// image imports only from allow-listed registries
	for _, src := range []string{"127.0.0.1:5000/x:1", "169.254.169.254/x:1", "localhost/x:1", "[::1]:5000/x:1"} {
		if res := f.json("POST", "/api/v1/projects/"+secProject+"/imports/inspect", r2adm, map[string]any{"source": src}); res.Status < 400 || res.Status >= 500 {
			t.Errorf("import inspect %s: %d %s", src, res.Status, res.Body)
		}
	}
	// the guarded client refuses internal addresses at dial time (also
	// after DNS resolution or a redirect: the check sees the dialled IP);
	// nothing is sent because the dial is refused before connecting
	cl := upstream.NewClient(true, 2*time.Second)
	for _, u := range targets {
		pu, _ := url.Parse(u)
		res, err := cl.Get(pu.String())
		if err == nil {
			res.Body.Close()
			t.Errorf("guarded client reached %s", u)
		}
	}
	// redirects: plain http targets are refused by CheckRedirect, https
	// targets go through the same dial check as the first hop
	for _, target := range []string{"http://127.0.0.1/", "http://169.254.169.254/latest/meta-data/", "http://example.com/"} {
		rq, _ := http.NewRequest("GET", target, nil)
		prev, _ := http.NewRequest("GET", "https://registry.example/v2/", nil)
		if err := upstream.CheckRedirect(rq, []*http.Request{prev}); err == nil {
			t.Errorf("redirect to %s allowed", target)
		}
	}
	if res, err := cl.Get("https://127.0.0.1:1/"); err == nil {
		res.Body.Close()
		t.Error("guarded client reached https loopback")
	}
}

// ---------- CSRF and open redirects ----------

func TestR15CSRFAndOpenRedirect(t *testing.T) {
	f := newSecFixture(t, nil)
	b := login(t, f.r2env, "admin", "Adminpass123")
	// cookie session without the X-Requested-With header: refused
	req, _ := http.NewRequest("POST", f.base+"/api/v1/projects", strings.NewReader(`{"name":"csrf1"}`))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: b.cookie})
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 403 {
		t.Fatalf("cookie POST without X-Requested-With: %d", res.StatusCode)
	}
	// form-encoded cross-site request: refused
	req, _ = http.NewRequest("POST", f.base+"/api/v1/projects", strings.NewReader(`name=csrf2`))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example")
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: b.cookie})
	res, _ = http.DefaultClient.Do(req)
	res.Body.Close()
	if res.StatusCode < 400 {
		t.Fatalf("cross-site form POST: %d", res.StatusCode)
	}
	if code, _ := b.do("POST", "/api/v1/projects", map[string]any{"name": "csrf3"}); code != 201 {
		t.Fatalf("UI request: %d", code)
	}
	// the session cookie is HttpOnly + SameSite=Strict
	lr := f.do("POST", "/api/v1/auth/login", "", strings.NewReader(`{"username":"admin","password":"Adminpass123"}`), "Content-Type", "application/json", "X-Requested-With", "XMLHttpRequest")
	sc := lr.Header.Get("Set-Cookie")
	if !strings.Contains(sc, "HttpOnly") || !strings.Contains(sc, "SameSite=Strict") || !strings.Contains(sc, "Path=/") {
		t.Fatalf("session cookie flags: %q", sc)
	}
	// session fixation: a token chosen by the attacker is never accepted
	fx := f.do("GET", "/api/v1/me", "", nil, "Cookie", auth.SessionCookieName+"=anc_s_attackerchosen")
	if fx.Status != 401 {
		t.Fatalf("fixated session cookie: %d", fx.Status)
	}
	// open redirects: the SSO endpoints redirect only to fixed paths
	for _, next := range []string{"//evil.example", "https://evil.example", "/\\evil.example", "https:evil.example", "javascript:alert(1)"} {
		for _, p := range []string{"/api/v1/auth/oidc/1/start?next=" + url.QueryEscape(next), "/api/v1/auth/oidc/1/callback?state=x&code=y&next=" + url.QueryEscape(next)} {
			res := f.do("GET", p, "", nil)
			if loc := res.Header.Get("Location"); loc != "" && !strings.HasPrefix(loc, "/") || strings.HasPrefix(loc, "//") || strings.Contains(loc, "evil") {
				t.Errorf("GET %s redirects to %q", p, loc)
			}
		}
	}
}

// ---------- brute force ----------

func shortLimiter(t *testing.T) {
	oldFree, oldBase, oldIP := auth.LoginFreeFailures, auth.LoginBackoffBase, auth.LoginIPMaxFailures
	auth.LoginFreeFailures, auth.LoginBackoffBase, auth.LoginIPMaxFailures = 2, 30*time.Second, 1000
	t.Cleanup(func() {
		auth.LoginFreeFailures, auth.LoginBackoffBase, auth.LoginIPMaxFailures = oldFree, oldBase, oldIP
	})
}

// Every password path shares the limiter: web login, Basic on /v2 and
// /repository, Bearer, npm login and the password change.
func TestR15BruteForceAllPasswordPaths(t *testing.T) {
	shortLimiter(t)
	var f *secFixture
	try := map[string]func(pw string) *resp{
		"ui login": func(pw string) *resp {
			return f.do("POST", "/api/v1/auth/login", "", strings.NewReader(`{"username":"mallory","password":"`+pw+`"}`),
				"Content-Type", "application/json", "X-Requested-With", "XMLHttpRequest")
		},
		"basic /v2":         func(pw string) *resp { return f.do("GET", "/v2/", "mallory:"+pw, nil) },
		"basic /repository": func(pw string) *resp { return f.do("GET", "/repository/pypi/zother/simple/", "mallory:"+pw, nil) },
		"bearer": func(pw string) *resp {
			return f.do("GET", "/v2/", "", nil, "Authorization", "Bearer "+base64Std("mallory:"+pw))
		},
		"npm login": func(pw string) *resp {
			return f.do("PUT", "/repository/npm/zother/-/user/org.couchdb.user:mallory", "",
				strings.NewReader(`{"name":"mallory","password":"`+pw+`"}`), "Content-Type", "application/json")
		},
	}
	for name, fn := range try {
		t.Run(name, func(t *testing.T) {
			f = newSecFixture(t, nil) // fresh limiter state
			var last *resp
			for i := 0; i < auth.LoginFreeFailures+1; i++ {
				last = fn("wrong-password")
			}
			if last.Status != 429 || last.Header.Get("Retry-After") == "" {
				t.Fatalf("%s: after %d failures %d (Retry-After %q)", name, auth.LoginFreeFailures+1, last.Status, last.Header.Get("Retry-After"))
			}
			if bytes.Contains(last.Body, []byte("mallory")) {
				t.Fatalf("lockout message names the user: %s", last.Body)
			}
			// locked even with the right password
			if r := fn("Mallorypass123"); r.Status != 429 {
				t.Fatalf("%s: right password while locked: %d", name, r.Status)
			}
		})
	}
	// password change: the old password check is throttled too
	f = newSecFixture(t, nil)
	b := login(t, f.r2env, "mallory", "Mallorypass123")
	var code int
	for i := 0; i < auth.LoginFreeFailures+1; i++ {
		code, _ = b.do("POST", "/api/v1/me/password", map[string]string{"old_password": "wrong", "new_password": "Newpass12345"})
	}
	if code != 429 {
		t.Fatalf("password change brute force: %d", code)
	}
	// error messages do not tell unknown users from wrong passwords
	f = newSecFixture(t, nil)
	r1 := f.do("POST", "/api/v1/auth/login", "", strings.NewReader(`{"username":"nosuchuser","password":"x"}`), "Content-Type", "application/json")
	r2 := f.do("POST", "/api/v1/auth/login", "", strings.NewReader(`{"username":"mallory","password":"x"}`), "Content-Type", "application/json")
	if r1.Status != r2.Status || !bytes.Equal(r1.Body, r2.Body) {
		t.Fatalf("login answers differ: %d %s / %d %s", r1.Status, r1.Body, r2.Status, r2.Body)
	}
}

func base64Std(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// Per-IP limit across user names, and X-Forwarded-For spoofing: without
// trusted proxies the header is ignored; behind a trusted proxy only the
// hop the proxy appended counts.
func TestR15BruteForcePerIPAndSpoofedXFF(t *testing.T) {
	oldFree, oldIP, oldUser := auth.LoginFreeFailures, auth.LoginIPMaxFailures, auth.LoginUserMaxFailures
	auth.LoginFreeFailures, auth.LoginIPMaxFailures, auth.LoginUserMaxFailures = 1000, 5, 0
	t.Cleanup(func() {
		auth.LoginFreeFailures, auth.LoginIPMaxFailures, auth.LoginUserMaxFailures = oldFree, oldIP, oldUser
	})
	f := newSecFixture(t, nil)
	var last *resp
	for i := 0; i < 5; i++ {
		last = f.do("GET", "/v2/", fmt.Sprintf("user%d:wrong", i), nil, "X-Forwarded-For", fmt.Sprintf("203.0.113.%d", i))
	}
	if last.Status != 429 {
		t.Fatalf("per-IP limit over many names (rotating XFF ignored): %d", last.Status)
	}

	g := newSecFixture(t, func(c *config.Config) { c.Server.TrustedProxies = []string{"127.0.0.1"} })
	for i := 0; i < 5; i++ {
		last = g.do("GET", "/v2/", fmt.Sprintf("user%d:wrong", i), nil, "X-Forwarded-For", fmt.Sprintf("192.0.2.%d, 198.51.100.7", i))
	}
	if last.Status != 429 {
		t.Fatalf("spoofed left-most XFF hops escaped the limiter: %d", last.Status)
	}
	if r := g.do("GET", "/v2/", r2adm, nil, "X-Forwarded-For", "198.51.100.8"); r.Status != 200 {
		t.Fatalf("other client behind the proxy: %d", r.Status)
	}
}

// ---------- request rate limits ----------

func TestR15RateLimits(t *testing.T) {
	f := newSecFixture(t, func(c *config.Config) {
		c.Limits.APIRPS, c.Limits.APIBurst = 0.01, 40 // the fixture set-up stays within the bursts
		c.Limits.ExpensiveRPS, c.Limits.ExpensiveBurst = 0.01, 2
		c.Limits.RegistryRPS, c.Limits.RegistryBurst = 0.01, 8
		c.Limits.UserFactor, c.Limits.RobotFactor = 1, 2
	})
	var last *resp
	for i := 0; i < 41; i++ {
		last = f.do("GET", "/api/v1/projects", f.mallory, nil)
	}
	if last.Status != 429 || last.Header.Get("Retry-After") == "" {
		t.Fatalf("API flood: %d %v", last.Status, last.Header)
	}
	// the registry budget is separate: CI pulls are not throttled by API use
	if r := f.do("GET", "/v2/", f.mallory, nil); r.Status != 200 {
		t.Fatalf("registry after API flood: %d", r.Status)
	}
	// a robot gets its own (larger) budget
	for i := 0; i < 16; i++ {
		if r := f.do("GET", "/v2/", f.otherBot, nil); r.Status != 200 {
			t.Fatalf("robot pull %d: %d", i, r.Status)
		}
	}
	if r := f.do("GET", "/v2/", f.otherBot, nil); r.Status != 429 {
		t.Fatalf("robot over its budget: %d", r.Status)
	}
	// expensive endpoints have their own small budget (anonymous: per IP)
	for i := 0; i < 2; i++ {
		f.do("POST", "/api/v1/auth/login", "", strings.NewReader(`{"username":"x","password":"y"}`), "Content-Type", "application/json")
	}
	if r := f.do("POST", "/api/v1/auth/login", "", strings.NewReader(`{"username":"x","password":"y"}`), "Content-Type", "application/json"); r.Status != 429 {
		t.Fatalf("login flood: %d", r.Status)
	}
	if f.srv.Limiter.Throttled()["rate"] == 0 {
		t.Fatalf("throttling not counted: %v", f.srv.Limiter.Throttled())
	}
	// the health check is never throttled
	for i := 0; i < 50; i++ {
		if r := f.do("GET", "/healthz", "", nil); r.Status != 200 {
			t.Fatalf("healthz: %d", r.Status)
		}
	}
	// limits.enabled=false turns them off
	g := newSecFixture(t, func(c *config.Config) {
		off := false
		c.Limits.Enabled = &off
		c.Limits.APIRPS, c.Limits.APIBurst = 0.01, 1
	})
	for i := 0; i < 5; i++ {
		if r := g.do("GET", "/api/v1/projects", g.mallory, nil); r.Status != 200 {
			t.Fatalf("limits disabled: %d", r.Status)
		}
	}
	if !g.srv.Limiter.Config().Disabled {
		t.Fatal("limiter enabled although limits.enabled=false")
	}
}

// Limits changed in the web UI apply at once, without a restart: globally
// and for one project's registry budget.
func TestLimitsChangedAtRunTime(t *testing.T) {
	f := newSecFixture(t, func(c *config.Config) {
		c.Limits.RegistryRPS, c.Limits.RegistryBurst = 0.01, 4
		c.Limits.UserFactor, c.Limits.RobotFactor = 1, 1
	})
	pull := func(path string) int { return f.do("GET", path, f.mallory, nil).Status }
	for i := 0; i < 4; i++ {
		pull("/v2/")
	}
	if c := pull("/v2/"); c != 429 {
		t.Fatalf("configured budget: %d", c)
	}
	// switched off globally in the UI
	f.expect(f.json("PUT", "/api/v1/admin/limits", r2adm, map[string]any{"enabled": false}), 200, "limits off")
	if c := pull("/v2/"); c != 200 {
		t.Fatalf("limits off: %d", c)
	}
	f.expect(f.json("PUT", "/api/v1/admin/limits", r2adm, map[string]any{"enabled": nil}), 200, "limits back")
	if c := pull("/v2/"); c != 429 {
		t.Fatalf("limits back on: %d", c)
	}
	// a project's own registry budget: a separate, larger bucket
	f.expect(f.json("PUT", "/api/v1/projects/zother/limits", r2adm, map[string]any{"registry_rps": 0.01, "registry_burst": 20}), 200, "project limits")
	for i := 0; i < 20; i++ {
		if c := pull("/v2/zother/app/tags/list"); c == 429 {
			t.Fatalf("project budget request %d refused", i)
		}
	}
	if c := pull("/v2/zother/app/tags/list"); c != 429 {
		t.Fatalf("project budget not enforced: %d", c)
	}
}
