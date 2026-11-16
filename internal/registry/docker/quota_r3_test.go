package docker

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"sync"
	"testing"
	"time"
)

// R2-1: 1 MiB quota, 20 upload sessions opened in advance, then 20 parallel
// streamed (chunked, no Content-Length) PATCHes of 900 KiB each. The bytes
// accepted in total may not exceed the quota.
func TestQuotaParallelStreamedUploads(t *testing.T) {
	for _, streamed := range []bool{true, false} {
		t.Run("streamed="+strconv.FormatBool(streamed), func(t *testing.T) {
			e := newEnv(t)
			const quota = 1 << 20
			e.setQuota(quota)
			const n = 20
			locs := make([]string, n)
			for i := range locs {
				r := e.do("POST", "/v2/proj/app/blobs/uploads/", "dev", nil, nil)
				expect(t, r, http.StatusAccepted)
				locs[i] = e.srv.URL + r.Header.Get("Location")
			}
			chunk := bytes.Repeat([]byte("z"), 900<<10)
			var wg sync.WaitGroup
			start := make(chan struct{})
			codes := make([]int, n)
			for i := range locs {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					pr, pw := io.Pipe()
					go func() {
						<-start
						// Trickle the body so that all requests overlap.
						for off := 0; off < len(chunk); off += 60 << 10 {
							if _, err := pw.Write(chunk[off : off+60<<10]); err != nil {
								return
							}
							time.Sleep(time.Millisecond)
						}
						pw.Close()
					}()
					var body io.Reader = pr
					req, _ := http.NewRequest("PATCH", locs[i], body)
					if !streamed {
						req.ContentLength = int64(len(chunk))
					}
					req.SetBasicAuth("dev", testPassword)
					res, err := http.DefaultTransport.RoundTrip(req)
					if err != nil {
						pr.CloseWithError(err)
						return
					}
					io.Copy(io.Discard, res.Body)
					res.Body.Close()
					pr.CloseWithError(io.ErrClosedPipe)
					codes[i] = res.StatusCode
				}(i)
			}
			close(start)
			wg.Wait()
			accepted := 0
			for i, c := range codes {
				switch c {
				case http.StatusAccepted:
					accepted++
				case http.StatusRequestEntityTooLarge:
				default:
					t.Fatalf("PATCH %d: status %d", i, c)
				}
			}
			if accepted == 0 || int64(accepted*len(chunk)) > quota {
				t.Fatalf("accepted %d PATCHes of %d bytes with quota %d", accepted, len(chunk), quota)
			}
			if u := e.usage(); u > quota {
				t.Fatalf("usage %d exceeds quota %d", u, quota)
			}
			if r := e.d.Store.Quota().Reserved(e.proj.ID); r != 0 {
				t.Fatalf("reservations left: %d", r)
			}
			// Rejected uploads leave no chunks behind.
			keys, _ := e.d.Blobs.List(context.Background(), "docker/uploads/")
			if len(keys) != accepted {
				t.Fatalf("chunk objects = %d, want %d", len(keys), accepted)
			}
		})
	}
}

func TestUploadSessionCap(t *testing.T) {
	e := newEnv(t)
	old := MaxProjectUploads
	MaxProjectUploads = 3
	t.Cleanup(func() { MaxProjectUploads = old })
	var last string
	for i := 0; i < 3; i++ {
		r := e.do("POST", "/v2/proj/app/blobs/uploads/", "dev", nil, nil)
		expect(t, r, http.StatusAccepted)
		last = r.Header.Get("Location")
	}
	r := e.do("POST", "/v2/proj/other/blobs/uploads/", "dev", nil, nil)
	expect(t, r, http.StatusTooManyRequests)
	if r.errCode() != codeTooManyRequests {
		t.Fatalf("code = %s", r.errCode())
	}
	// Other projects are not affected; finishing a session frees a slot.
	expect(t, e.do("POST", "/v2/pub/app/blobs/uploads/", "dev", nil, nil), http.StatusAccepted)
	expect(t, e.do("DELETE", last, "dev", nil, nil), http.StatusNoContent)
	expect(t, e.do("POST", "/v2/proj/other/blobs/uploads/", "dev", nil, nil), http.StatusAccepted)
}

// R2-3: a layer that may not be downloaded from the source repository
// because of the vulnerability policy cannot be mounted elsewhere either.
func TestMountRespectsPullPolicy(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	dg, mfb := e.pushImage("proj/app", "v1", "dev", "amd64", []byte("vulnerable layer"))
	var mf manifest
	_ = json.Unmarshal(mfb, &mf)
	ldg := mf.Layers[0].Digest
	a, _ := e.d.Store.FindArtifact(ctx, e.proj.ID, "docker", "app", dg)
	e.policy.mu.Lock()
	e.policy.blocked[a.ID] = true
	e.policy.mu.Unlock()
	e.proj.PreventVulnerable = true
	if err := e.d.Store.UpdateProject(ctx, e.proj); err != nil {
		t.Fatal(err)
	}
	expect(t, e.do("GET", "/v2/proj/app/blobs/"+ldg, "dev", nil, nil), http.StatusPreconditionFailed)
	// Mount falls back to a regular upload (202) and links nothing.
	expect(t, e.do("POST", "/v2/pub/dst/blobs/uploads/?mount="+ldg+"&from=proj/app", "dev", nil, nil), http.StatusAccepted)
	expect(t, e.do("HEAD", "/v2/pub/dst/blobs/"+ldg, "dev", nil, nil), http.StatusNotFound)
	// The config blob is not restricted and can be mounted.
	expect(t, e.do("POST", "/v2/pub/dst/blobs/uploads/?mount="+mf.Config.Digest+"&from=proj/app", "dev", nil, nil), http.StatusCreated)
	// Once the image passes the policy the layer can be mounted.
	e.policy.mu.Lock()
	e.policy.blocked[a.ID] = false
	e.policy.mu.Unlock()
	expect(t, e.do("POST", "/v2/pub/dst/blobs/uploads/?mount="+ldg+"&from=proj/app", "dev", nil, nil), http.StatusCreated)
}

// R2-4: deleting an image releases its quota even when its blobs stay in
// storage (shared with another project), and a new push fits again.
func TestDeleteManifestFreesQuota(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	layer := bytes.Repeat([]byte("L"), 5000)
	e.pushImage("pub/app", "v1", "dev", "amd64", layer) // same layer in another project
	e.setQuota(5600)
	dg, mfb := e.pushImage("proj/app", "v1", "dev", "amd64", layer)
	if u := e.usage(); u < 5000 {
		t.Fatalf("usage after push = %d", u)
	}
	var mf manifest
	_ = json.Unmarshal(mfb, &mf)
	expect(t, e.do("DELETE", "/v2/proj/app/manifests/"+dg, "admin", nil, nil), http.StatusAccepted)
	if u := e.usage(); u != 0 {
		t.Fatalf("usage after deleting the only image = %d, want 0", u)
	}
	expect(t, e.do("HEAD", "/v2/proj/app/blobs/"+mf.Layers[0].Digest, "dev", nil, nil), http.StatusNotFound)
	// A different image of almost the full quota fits again.
	e.pushImage("proj/app", "v2", "dev", "arm64", bytes.Repeat([]byte("M"), 5000))

	// A layer shared by two manifests of the repository stays linked until
	// the last one is deleted; deletion through the store (REST API path)
	// unlinks as well.
	e.setQuota(0)
	shared := bytes.Repeat([]byte("S"), 100)
	d1, _ := e.pushImage("proj/two", "a", "dev", "amd64", shared)
	d2, _ := e.pushImage("proj/two", "b", "dev", "arm64", shared)
	sdg := sha256Digest(shared)
	a1, _ := e.d.Store.FindArtifact(ctx, e.proj.ID, "docker", "two", d1)
	if err := e.d.Store.DeleteArtifact(ctx, a1.ID); err != nil {
		t.Fatal(err)
	}
	expect(t, e.do("HEAD", "/v2/proj/two/blobs/"+sdg, "dev", nil, nil), http.StatusOK)
	a2, _ := e.d.Store.FindArtifact(ctx, e.proj.ID, "docker", "two", d2)
	if err := e.d.Store.DeleteArtifact(ctx, a2.ID); err != nil {
		t.Fatal(err)
	}
	expect(t, e.do("HEAD", "/v2/proj/two/blobs/"+sdg, "dev", nil, nil), http.StatusNotFound)
}
