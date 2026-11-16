package imports

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"anchorage/internal/auth"
	"anchorage/internal/store"
	"anchorage/internal/upstream"
)

// proxyEnv: project svc is a pull-through cache of the test upstream and
// user alice (password "pw-alice-123") may pull from it.
func proxyEnv(t *testing.T, on bool) *env {
	e := newEnv(t)
	e.reg.PullThrough = e.svc.PullThrough
	ctx := context.Background()
	hash, err := auth.HashPassword("pw-alice-123")
	if err != nil {
		t.Fatal(err)
	}
	u := &store.User{Username: "alice", PasswordHash: hash}
	if err := e.d.Store.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := e.d.Store.SetMember(ctx, e.proj.ID, u.ID, store.RoleDeveloper); err != nil {
		t.Fatal(err)
	}
	if on {
		e.proj.DockerProxyRegistry = e.up.Host
		if err := e.d.Store.UpdateProject(ctx, e.proj); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

// authPull fetches a manifest as alice (anonymous with anon set).
func (e *env) authPull(repo, ref string, anon bool) (int, string, []byte) {
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+"/v2/svc/"+repo+"/manifests/"+ref, nil)
	req.Header.Set("Accept", upstream.MediaTypeDockerManifestList+", "+upstream.MediaTypeDockerManifest)
	if !anon {
		req.SetBasicAuth("alice", "pw-alice-123")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header.Get("Docker-Content-Digest"), b
}

func (e *env) imports() []*store.ImageImport {
	js, err := e.d.Store.ListImageImports(context.Background(), e.proj.ID, 100)
	if err != nil {
		e.t.Fatal(err)
	}
	return js
}

func TestPullThroughOffByDefault(t *testing.T) {
	e := proxyEnv(t, false)
	e.up.AddImage("library/nginx", "1.27", "linux/amd64", 100)
	if code, _, _ := e.authPull("library/nginx", "1.27", false); code != 404 {
		t.Fatalf("pull without proxy: %d", code)
	}
	if n := len(e.imports()); n != 0 || e.up.Hits("manifest") != 0 {
		t.Fatalf("upstream contacted: %d imports, %d manifest hits", n, e.up.Hits("manifest"))
	}
}

func TestPullThroughImportsAndServes(t *testing.T) {
	e := proxyEnv(t, true)
	ix := e.up.AddIndex("library/nginx", "1.27", 200, "linux/amd64", "linux/arm64", "linux/s390x")
	// anonymous pulls never fill the cache
	if code, _, _ := e.authPull("library/nginx", "1.27", true); code != 404 {
		t.Fatalf("anonymous pull: %d", code)
	}
	if len(e.imports()) != 0 {
		t.Fatal("anonymous pull started an import")
	}
	code, dg, body := e.authPull("library/nginx", "1.27", false)
	if code != 200 || dg == "" {
		t.Fatalf("pull-through: %d %s", code, body)
	}
	var idx struct {
		Manifests []struct {
			Digest   string `json:"digest"`
			Platform struct {
				Architecture string `json:"architecture"`
			} `json:"platform"`
		} `json:"manifests"`
	}
	if err := json.Unmarshal(body, &idx); err != nil {
		t.Fatal(err)
	}
	if len(idx.Manifests) != 2 {
		t.Fatalf("index has %d platforms, want amd64 and arm64: %s", len(idx.Manifests), body)
	}
	amd := ix.Children["linux/amd64"]
	if c, d, _ := e.authPull("library/nginx", amd.Digest, false); c != 200 || d != amd.Digest {
		t.Fatalf("child manifest: %d %s", c, d)
	}
	for _, l := range append(amd.Layers, amd.Config) {
		if c := e.blobStatus("library/nginx", l); c != 200 {
			t.Fatalf("blob %s: %d", l, c)
		}
	}
	js := e.imports()
	if len(js) != 1 || js[0].Status != store.ImportDone || js[0].CreatedBy != "alice" || js[0].TargetTag != "1.27" {
		t.Fatalf("import job: %+v", js)
	}
	// served from the project now
	hits := e.up.Hits("manifest")
	if c, _, _ := e.authPull("library/nginx", "1.27", false); c != 200 || e.up.Hits("manifest") != hits {
		t.Fatalf("second pull: %d, upstream manifest hits %d -> %d", c, hits, e.up.Hits("manifest"))
	}
}

func TestPullThroughSingleArchAndMissing(t *testing.T) {
	e := proxyEnv(t, true)
	im := e.up.AddImage("team/app", "v1", "linux/arm/v7", 100)
	if c, d, _ := e.authPull("team/app", "v1", false); c != 200 || d != im.Digest {
		t.Fatalf("single-arch image: %d %s", c, d)
	}
	// an index without amd64 / arm64 is imported whole
	e.up.AddIndex("team/legacy", "1", 100, "linux/arm/v7", "linux/386")
	c, _, body := e.authPull("team/legacy", "1", false)
	if c != 200 || strings.Count(string(body), `"digest"`) != 2 {
		t.Fatalf("index without default platforms: %d %s", c, body)
	}
	c, _, body = e.authPull("team/none", "v9", false)
	if c != 404 || !strings.Contains(string(body), "MANIFEST_UNKNOWN") || !strings.Contains(string(body), "pull-through") {
		t.Fatalf("missing upstream: %d %s", c, body)
	}
}

func TestPullThroughCoalesces(t *testing.T) {
	e := proxyEnv(t, true)
	e.up.AddImage("library/redis", "7", "linux/amd64", 1000, 1000)
	var wg sync.WaitGroup
	codes := make([]int, 6)
	for i := range codes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			codes[i], _, _ = e.authPull("library/redis", "7", false)
		}(i)
	}
	wg.Wait()
	for i, c := range codes {
		if c != 200 {
			t.Fatalf("pull %d: %d", i, c)
		}
	}
	if n := len(e.imports()); n != 1 {
		t.Fatalf("%d imports for concurrent pulls, want 1", n)
	}
}
