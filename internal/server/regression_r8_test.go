package server_test

// Round-8 review regression tests (shared package repositories, internal
// visibility, new UI), see docs/REVIEW.md, "Раунд 8".

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"anchorage/internal/store"
)

// r8Setup: alice owns "shared" (packages, internal, composer acme/lib) and
// "svcb" (service, internal, image svcb/app:v1) and the private "svca".
// bob is a plain user without memberships. Returns the env, the svca project
// robot, a system robot with rights on svca only and one with "*" read/pull.
func r8Setup(t *testing.T) (e *r2env, robotA, robotNone, robotStar string) {
	e = newR2(t, nil)
	for _, u := range []string{"alice", "bob"} {
		e.expect(e.json("POST", "/api/v1/users", r2adm, map[string]any{"username": u, "password": "Passw0rd-" + u, "system_role": "developer"}), 201, u)
	}
	const al = "alice:Passw0rd-alice"
	e.expect(e.json("POST", "/api/v1/projects", al, map[string]any{"name": "shared", "kind": "packages", "internal": true}), 201, "shared")
	e.expect(e.json("POST", "/api/v1/projects", al, map[string]any{"name": "svcb", "internal": true}), 201, "svcb")
	e.expect(e.json("POST", "/api/v1/projects", al, map[string]any{"name": "svca"}), 201, "svca")
	e.expect(e.do("PUT", "/repository/composer/shared/upload?version=1.0.0", al, r6Pkg(t, "acme/lib")), 201, "composer upload")
	cfg, layer := randBytes(64), randBytes(128)
	e.expect(e.pushBlobMonolithic("svcb/app", al, cfg), 201, "config")
	e.expect(e.pushBlobMonolithic("svcb/app", al, layer), 201, "layer")
	e.expect(e.do("PUT", "/v2/svcb/app/manifests/v1", al, bytes.NewReader(imageManifest(cfg, layer)),
		"Content-Type", "application/vnd.oci.image.manifest.v1+json"), 201, "manifest")

	robot := func(path, creds string, body map[string]any) string {
		var rb struct{ Name, Secret string }
		e.expect(e.json("POST", path, creds, body), 201, "robot "+path).JSON(t, &rb)
		return rb.Name + ":" + rb.Secret
	}
	robotA = robot("/api/v1/projects/svca/robots", al, map[string]any{"name": "ci",
		"permissions": []any{map[string]any{"project": "svca", "actions": []string{"read", "pull", "push"}}}})
	robotNone = robot("/api/v1/robots", r2adm, map[string]any{"name": "nope",
		"permissions": []any{map[string]any{"project": "svca", "actions": []string{"read", "pull"}}}})
	robotStar = robot("/api/v1/robots", r2adm, map[string]any{"name": "star",
		"permissions": []any{map[string]any{"project": "*", "actions": []string{"read", "pull"}}}})
	return e, robotA, robotNone, robotStar
}

// Internal projects: every signed-in user reads and pulls, nobody else
// (anonymous, robots without an explicit permission) learns anything —
// except that a service project robot reads internal package repositories;
// pushes still need membership.
func TestR8InternalVisibilityMatrix(t *testing.T) {
	e, robotA, robotNone, robotStar := r8Setup(t)
	const bob = "bob:Passw0rd-bob"
	reads := []string{
		"/v2/svcb/app/tags/list",
		"/v2/svcb/app/manifests/v1",
		"/repository/composer/shared/packages.json",
		"/repository/composer/shared/p2/acme/lib.json",
		"/repository/composer/shared/dist/acme/lib/1.0.0.zip",
		"/repository/composer/shared/proxy-dist/acme/lib/1.0.0.zip",
		"/api/v1/projects/shared",
		"/api/v1/projects/shared/artifacts",
		"/api/v1/projects/svcb",
	}
	for _, p := range reads {
		e.expect(e.do("GET", p, "", nil), 401, "anonymous "+p)
		e.expect(e.do("GET", p, bob, nil), 200, "signed-in user "+p)
		e.expect(e.do("GET", p, robotStar, nil), 200, "system robot with * "+p)
		for _, rb := range []string{robotA, robotNone} {
			// A service project robot (robotA) reads internal package
			// repositories ("shared"), but no other internal project.
			if rb == robotA && strings.Contains(p, "shared") {
				e.expect(e.do("GET", p, rb, nil), 200, "service project robot "+p)
				continue
			}
			if r := e.do("GET", p, rb, nil); r.Status != 403 && r.Status != 404 {
				t.Fatalf("robot without rights on %s: %d %s", p, r.Status, r.Body)
			}
		}
	}
	// Listings: nothing internal for anonymous callers or unrelated robots;
	// the service project robot sees the internal package repository only.
	for _, creds := range []string{"", robotA, robotNone} {
		for _, p := range []string{"/v2/_catalog", "/api/v1/projects", "/api/v1/projects?kind=packages", "/api/v1/search?q=a", "/api/v1/groups"} {
			body := string(e.expect(e.do("GET", p, creds, nil), 200, p).Body)
			if strings.Contains(body, "svcb") || (creds != robotA && (strings.Contains(body, "shared") || strings.Contains(body, "acme/lib"))) {
				t.Fatalf("%q sees internal data in %s: %s", creds, p, body)
			}
		}
	}
	if body := string(e.expect(e.do("GET", "/api/v1/projects?kind=packages", robotA, nil), 200, "robotA packages").Body); !strings.Contains(body, "shared") {
		t.Fatalf("service project robot does not list the internal package repository: %s", body)
	}
	e.expect(e.do("PUT", "/repository/composer/shared/upload?version=3.0.0", robotA, r6Pkg(t, "acme/lib")), 403, "service project robot push")
	if body := string(e.expect(e.do("GET", "/api/v1/search?q=acme", bob, nil), 200, "search").Body); !strings.Contains(body, "acme/lib") {
		t.Fatalf("signed-in user does not find internal package: %s", body)
	}
	// Internal grants read+pull only.
	e.expect(e.do("PUT", "/repository/composer/shared/upload?version=2.0.0", bob, r6Pkg(t, "acme/lib")), 403, "bob push composer")
	e.expect(e.do("DELETE", "/repository/composer/shared/packages/acme/lib/1.0.0", bob, nil), 403, "bob delete composer")
	e.expect(e.do("DELETE", "/repository/composer/shared/reservations/acme/lib", bob, nil), 403, "bob release name")
	e.expect(e.do("POST", "/v2/svcb/app/blobs/uploads/", bob, nil), 403, "bob docker push")
	e.expect(e.json("PUT", "/api/v1/projects/shared", bob, map[string]any{"internal": false}), 403, "bob settings")
	e.expect(e.json("POST", "/api/v1/projects/shared/members", bob, map[string]any{"username": "bob", "role": "developer"}), 403, "bob self-add")
	e.expect(e.do("PUT", "/repository/composer/shared/upload?version=2.0.0", robotStar, r6Pkg(t, "acme/lib")), 403, "read-only robot push")
}

// Packages repositories refuse images on every write path, including a
// cross-repository mount; switching a project with images to "packages" is 409.
func TestR8PackagesRefuseImages(t *testing.T) {
	e, _, _, _ := r8Setup(t)
	const al = "alice:Passw0rd-alice"
	cfg := randBytes(32)
	e.expect(e.pushBlobMonolithic("shared/app", al, cfg), 403, "monolithic blob into packages repo")
	e.expect(e.do("POST", "/v2/shared/app/blobs/uploads/", al, nil), 403, "start upload")
	r := e.do("GET", "/v2/svcb/app/manifests/v1", al, nil)
	var m struct{ Config struct{ Digest string } }
	r.JSON(t, &m)
	e.expect(e.do("POST", "/v2/shared/app/blobs/uploads/?mount="+m.Config.Digest+"&from=svcb/app", al, nil), 403, "cross-repo mount")
	e.expect(e.do("PUT", "/v2/shared/app/manifests/v1", al, bytes.NewReader(r.Body),
		"Content-Type", "application/vnd.oci.image.manifest.v1+json"), 403, "manifest")
	e.expect(e.json("PUT", "/api/v1/projects/svcb", al, map[string]any{"kind": "packages"}), 409, "svcb holds images")
	e.expect(e.json("PUT", "/api/v1/projects/svcb", al, map[string]any{"kind": "nope"}), 400, "bad kind")
	e.expect(e.json("PUT", "/api/v1/projects/shared", al, map[string]any{"kind": "service"}), 200, "packages -> service")
}

// Migration 110 on a database created before it: existing projects become
// "service" and not internal, data is kept.
func TestR8Migration110OnExistingDB(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	p := &store.Project{Name: "legacy", Public: true, SeverityThreshold: "HIGH"}
	if err := st.CreateProject(ctx, p); err != nil {
		t.Fatal(err)
	}
	q := &store.Project{Name: "legacy-priv", SeverityThreshold: "CRITICAL", QuotaBytes: 42}
	if err := st.CreateProject(ctx, q); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB.ExecContext(ctx, `INSERT INTO artifacts(project_id,format,name,version,digest,size,media_type,metadata,pushed_by,created_at,updated_at)
		VALUES(?,'docker','app','sha256:00','sha256:00',1,'x','{}','alice',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)`, p.ID); err != nil {
		t.Fatal(err)
	}
	// Downgrade to "before 110": drop the two columns (rebuild the table:
	// the CHECK constraint prevents ALTER TABLE DROP COLUMN).
	var ddl string
	if err := st.DB.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type='table' AND name='projects'`).Scan(&ddl); err != nil {
		t.Fatal(err)
	}
	cols := []string{}
	rows, err := st.DB.QueryContext(ctx, `SELECT name FROM pragma_table_info('projects') WHERE name NOT IN ('kind','internal','npm_proxy_url','go_proxy_url','docker_proxy_registry') ORDER BY cid`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			t.Fatal(err)
		}
		cols = append(cols, c)
	}
	rows.Close()
	list := strings.Join(cols, ",")
	// Migration 110 appended ", kind … , internal …" to the table DDL.
	i := strings.Index(ddl, ", kind TEXT")
	if i < 0 {
		t.Fatalf("unexpected projects DDL: %s", ddl)
	}
	oldDDL := strings.Replace(ddl[:i]+")", "CREATE TABLE projects", "CREATE TABLE projects_old", 1)
	for _, s := range []string{
		`PRAGMA foreign_keys=OFF`,
		oldDDL,
		`INSERT INTO projects_old(` + list + `) SELECT ` + list + ` FROM projects`,
		`DROP TABLE projects`,
		`ALTER TABLE projects_old RENAME TO projects`,
		`DELETE FROM schema_migrations WHERE version=110`,
		`DELETE FROM schema_migrations WHERE version=305`,
		`DELETE FROM schema_migrations WHERE version=306`,
		`DELETE FROM schema_migrations WHERE version=206`,
	} {
		if _, err := st.DB.ExecContext(ctx, s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	st.Close()

	st, err = store.Open(path)
	if err != nil {
		t.Fatalf("reopen (migration 110): %v", err)
	}
	defer st.Close()
	for _, name := range []string{"legacy", "legacy-priv"} {
		got, err := st.GetProjectByName(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		if got.Kind != store.KindService || got.Internal {
			t.Fatalf("%s after 110: kind=%q internal=%v", name, got.Kind, got.Internal)
		}
		if name == "legacy-priv" && (got.QuotaBytes != 42 || got.SeverityThreshold != "CRITICAL" || got.Public) {
			t.Fatalf("data lost: %+v", got)
		}
	}
	has, err := st.HasImages(ctx, p.ID)
	if err != nil || !has {
		t.Fatalf("artifacts lost: %v %v", has, err)
	}
	// The CHECK constraint is in place: an unknown kind is refused.
	if _, err := st.DB.ExecContext(ctx, `UPDATE projects SET kind='bogus' WHERE id=?`, p.ID); err == nil {
		t.Fatal("kind CHECK constraint missing after migration")
	}
}

// R8-2: the kind check of a manifest PUT happens before the body is read, the
// 409 check of PUT /projects before the update, without a common lock or
// transaction. A manifest whose body is still in flight while the project is
// switched to "packages" lands in the package repository.
func TestR8KindSwitchRacesManifestPush(t *testing.T) {
	e, _, _, _ := r8Setup(t)
	const al = "alice:Passw0rd-alice"
	e.expect(e.json("POST", "/api/v1/projects", al, map[string]any{"name": "svcc"}), 201, "svcc")
	cfg, layer := randBytes(16), randBytes(16)
	e.expect(e.pushBlobMonolithic("svcc/app", al, cfg), 201, "config")
	e.expect(e.pushBlobMonolithic("svcc/app", al, layer), 201, "layer")
	man := imageManifest(cfg, layer)

	// Upload sessions started before the switch (and a mount source).
	e.expect(e.json("POST", "/api/v1/projects", al, map[string]any{"name": "svcd"}), 201, "svcd")
	e.expect(e.pushBlobMonolithic("svcd/app", al, cfg), 201, "mount source")
	blob := randBytes(32)
	loc1 := e.expect(e.do("POST", "/v2/svcc/app/blobs/uploads/", al, nil), http.StatusAccepted, "start upload 1").Header.Get("Location")
	loc2 := e.expect(e.do("POST", "/v2/svcc/app/blobs/uploads/", al, nil), http.StatusAccepted, "start upload 2").Header.Get("Location")
	e.expect(e.do("PATCH", loc2, al, bytes.NewReader(blob), "Content-Type", "application/octet-stream"), http.StatusAccepted, "patch upload 2")

	conn, err := net.Dial("tcp", strings.TrimPrefix(e.base, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "PUT /v2/svcc/app/manifests/race HTTP/1.1\r\nHost: x\r\nAuthorization: Basic %s\r\n"+
		"Content-Type: application/vnd.oci.image.manifest.v1+json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
		base64.StdEncoding.EncodeToString([]byte(al)), len(man))
	conn.Write(man[:10])
	time.Sleep(300 * time.Millisecond) // the handler has passed the kind check and waits for the body
	e.expect(e.json("PUT", "/api/v1/projects/svcc", al, map[string]any{"kind": "packages"}), 200, "switch to packages (no images yet)")
	conn.Write(man[10:])
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("racing manifest PUT: status %d, want 403 DENIED", res.StatusCode)
	}
	// Sessions opened before the switch cannot be continued or finished.
	e.expect(e.do("PATCH", loc1, al, bytes.NewReader(blob), "Content-Type", "application/octet-stream"), http.StatusForbidden, "PATCH after switch")
	e.expect(e.do("PUT", loc2+"?digest="+digestOf(blob), al, nil), http.StatusForbidden, "finish upload after switch")
	e.expect(e.do("PUT", loc2+"?digest="+digestOf(blob), al, nil), http.StatusNotFound, "dropped session")
	e.expect(e.do("POST", "/v2/svcc/app/blobs/uploads/?mount="+digestOf(cfg)+"&from=svcd/app", al, nil), http.StatusForbidden, "mount after switch")
	p, err := e.st.GetProjectByName(t.Context(), "svcc")
	if err != nil {
		t.Fatal(err)
	}
	if has, _ := e.st.HasImages(t.Context(), p.ID); has && p.Kind == store.KindPackages {
		t.Fatalf("packages repository holds an image after a racing manifest PUT (status %d)", res.StatusCode)
	}
}

// R8-1: the "Как скачать" snippets interpolate artifact versions into shell
// commands. Composer versions cached by the Packagist proxy are copied from
// the upstream as is (a git branch name may contain ' $ ( ) | ;), so a
// snippet must quote them safely. The test renders the composer snippet with
// node and runs it with "composer" replaced by a harmless shell function.
func TestR8SnippetShellQuoting(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not installed")
	}
	dir := t.TempDir()
	marker := filepath.Join(dir, "pwned")
	script := filepath.Join(dir, "snip.js")
	js := `const fs=require('fs');const src=fs.readFileSync(process.argv[2],'utf8');
const grab=(n)=>{const i=src.indexOf('function '+n+'(');let d=0;for(let k=src.indexOf('{',i);k<src.length;k++){if(src[k]=='{')d++;else if(src[k]=='}'&&!--d)return src.slice(i,k+1);}};
const state={me:{name:'bob'},sys:{external_url:'https://registry.example.com'}};const location={origin:'https://registry.example.com',host:'registry.example.com'};
const i18n=fs.readFileSync(require('path').join(require('path').dirname(process.argv[2]),'i18n.js'),'utf8').replace("'use strict';",'');
eval(i18n+grab('externalURL')+grab('registryHost')+grab('installSnippets')+';globalThis.f=installSnippets');
const v="dev-x'$(touch${IFS}` + marker + `)'";
for(const s of f({format:'composer',project:'shared',name:'evil/pkg',version:v},{public:false}))process.stdout.write(s.text+'\n');`
	if err := os.WriteFile(script, []byte(js), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(node, script, filepath.Join("..", "ui", "static", "app.js")).Output()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(sh, "-c", "composer() { :; }\n"+string(out))
	cmd.Dir = dir
	_ = cmd.Run()
	if _, err := os.Stat(marker); err == nil {
		t.Fatalf("pasting the snippet runs a command embedded in the version:\n%s", out)
	}
}
