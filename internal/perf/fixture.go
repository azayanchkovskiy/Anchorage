package perf

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"anchorage/internal/auth"
	"anchorage/internal/registry/docker"
	"anchorage/internal/storage"
	"anchorage/internal/store"
	"golang.org/x/sync/errgroup"
)

type Dataset struct {
	Projects     int    `json:"projects"`
	Versions     int    `json:"versions"`
	Distribution string `json:"distribution"`
	Seed         int64  `json:"seed"`
}

type Manifest struct {
	Dataset  Dataset        `json:"dataset"`
	Counts   map[string]int `json:"counts"`
	Visible  []string       `json:"restricted_projects"`
	Checksum string         `json:"checksum"`
}

func fixtureCredentials(s *Stack, role string) (string, string) {
	if role == "admin" {
		return "admin", s.adminPassword
	}
	if role == "restricted" {
		return "perf-reader", fixtureHash([]byte("reader:" + s.adminPassword))
	}
	return "", ""
}

func fixtureHash(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func fixtureName(i int) string    { return fmt.Sprintf("perf-%04d", i) }

func fixtureManifest(d Dataset) (Manifest, error) {
	if d.Projects < 10 || d.Projects > 1000 || d.Projects%10 != 0 || d.Versions < 0 || d.Versions > 100000 || (d.Distribution != "uniform" && d.Distribution != "concentrated") {
		return Manifest{}, errors.New("invalid fixture dimensions or distribution")
	}
	m := Manifest{Dataset: d, Counts: make(map[string]int, d.Projects)}
	remaining, projects := d.Versions, d.Projects
	for i := 0; i < d.Projects; i++ {
		name := fixtureName(i)
		count := (remaining + projects - 1) / projects
		if i == 0 && d.Distribution == "concentrated" {
			count = d.Versions * 4 / 5
		}
		m.Counts[name] = count
		remaining -= count
		projects--
		if i%10 == 0 {
			m.Visible = append(m.Visible, name)
		}
	}
	raw, err := json.Marshal(struct {
		Layout  Manifest
		Objects map[string][]byte
	}{m, fixtureContent(d).objects()})
	if err != nil {
		return Manifest{}, err
	}
	m.Checksum = fixtureHash(raw)
	return m, nil
}

type fixtureBlobs struct {
	layer, config, manifest, pkg []byte
}

func fixtureContent(d Dataset) fixtureBlobs {
	if d.Versions == 0 {
		return fixtureBlobs{}
	}
	var payload bytes.Buffer
	gzipWriter := gzip.NewWriter(&payload)
	archive := tar.NewWriter(gzipWriter)
	contents := fmt.Sprintf("Anchorage fixture %d", d.Seed)
	archive.WriteHeader(&tar.Header{Name: "fixture/README", Mode: 0644, Size: int64(len(contents))})
	io.WriteString(archive, contents)
	archive.Close()
	gzipWriter.Close()
	b := fixtureBlobs{layer: make([]byte, 1024), pkg: payload.Bytes()}
	b.config = []byte(fmt.Sprintf(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":["sha256:%s"]}}`, fixtureHash(b.layer)))
	b.manifest = []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":"%s","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:%s","size":%d},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"sha256:%s","size":%d}]}`, docker.MediaTypeOCIManifest, fixtureHash(b.config), len(b.config), fixtureHash(b.layer), len(b.layer)))
	return b
}

func (b fixtureBlobs) objects() map[string][]byte {
	out := map[string][]byte{}
	if len(b.pkg) > 0 {
		out["packages/perf/"+fixtureHash(b.pkg)] = b.pkg
		for _, v := range [][]byte{b.config, b.layer, b.manifest} {
			out[docker.BlobKey("sha256:"+fixtureHash(v))] = v
		}
	}
	return out
}

func (b fixtureBlobs) image(ctx context.Context, db *store.Store, p *store.Project) error {
	const repo = "image"
	var meta docker.Metadata
	if err := json.Unmarshal(b.manifest, &struct {
		Layers any `json:"layers"`
	}{Layers: &meta.Layers}); err != nil {
		return err
	}
	meta.Repository = p.Name + "/" + repo
	meta.ManifestSize = int64(len(b.manifest))
	meta.Config = "sha256:" + fixtureHash(b.config)
	meta.ConfigMediaType = "application/vnd.oci.image.config.v1+json"
	meta.Tags = []string{"latest"}
	meta.Architecture, meta.OS = "amd64", "linux"
	raw, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	dg := "sha256:" + fixtureHash(b.manifest)
	a := store.Artifact{ProjectID: p.ID, Format: store.FormatDocker, Name: repo, Version: dg, Digest: dg, Size: int64(len(b.manifest) + len(b.layer)), Metadata: raw, MediaType: docker.MediaTypeOCIManifest, PushedBy: "admin"}
	for _, data := range [][]byte{b.config, b.layer} {
		if err := db.LinkDockerBlob(ctx, p.ID, repo, "sha256:"+fixtureHash(data), int64(len(data))); err != nil {
			return err
		}
	}
	if err = db.UpsertArtifact(ctx, &a); err != nil {
		return err
	}
	_, err = db.SetDockerTag(ctx, p.ID, repo, "latest", a.ID)
	return err
}

func populate(ctx context.Context, db *store.Store, s *Stack, m Manifest) error {
	admin, err := db.GetUserByName(ctx, "admin")
	if err != nil {
		return err
	}
	name, pw := fixtureCredentials(s, "restricted")
	hash, err := auth.HashPassword(pw)
	if err != nil {
		return err
	}
	reader := store.User{Username: name, PasswordHash: hash, SystemRole: store.SysNoRole}
	if err = db.CreateUser(ctx, &reader); err != nil {
		return err
	}
	b := fixtureContent(m.Dataset)
	digest := fixtureHash(b.pkg)
	workerCtx, cancel := context.WithCancel(ctx)
	group, worker := errgroup.WithContext(workerCtx)
	defer func() { cancel(); group.Wait() }()
	group.SetLimit(8)
	for i := 0; i < m.Dataset.Projects; i++ {
		p := store.Project{Name: fixtureName(i)}
		if err = db.CreateProject(ctx, &p); err != nil {
			return err
		}
		if err = db.SetMember(ctx, p.ID, admin.ID, store.RoleProjectAdmin); err != nil {
			return err
		}
		if i%10 == 0 {
			if err = db.SetMember(ctx, p.ID, reader.ID, store.RoleGuest); err != nil {
				return err
			}
		}
		n := m.Counts[p.Name]
		if n == 0 {
			continue
		}
		if err = b.image(ctx, db, &p); err != nil {
			return err
		}
		for first := 1; first < n; first += 500 {
			if worker.Err() != nil {
				return errors.Join(worker.Err(), group.Wait())
			}
			group.Go(func() error {
				for j := first; j < min(n, first+500); j++ {
					version := fmt.Sprintf("1.0.%d", j)
					pkg := fmt.Sprintf("pkg-%03d", j%100)
					a := store.Artifact{ProjectID: p.ID, Format: store.FormatPyPI, Name: pkg, Version: version, Digest: "sha256:" + digest, PushedBy: "admin"}
					f := store.ArtifactFile{Filename: pkg + "-" + version + ".tar.gz", SHA256: digest, Size: int64(len(b.pkg)), BlobKey: "packages/perf/" + digest}
					if err := db.PublishArtifact(worker, &a, []*store.ArtifactFile{&f}); err != nil {
						return err
					}
				}
				return nil
			})
		}
	}
	return group.Wait()
}

func Seed(ctx context.Context, s *Stack, d Dataset) (Manifest, error) {
	m, err := fixtureManifest(d)
	if err != nil {
		return Manifest{}, err
	}
	if _, err = os.Stat(filepath.Join(s.dir, "fixture-id")); !errors.Is(err, os.ErrNotExist) {
		return Manifest{}, errors.New("seed requires an unused stack")
	}
	if err = s.StopApp(ctx); err != nil {
		return Manifest{}, err
	}
	if err = resetFixtureObjects(ctx, s, m); err != nil {
		return Manifest{}, err
	}
	db, err := store.OpenDriver(s.Config.DB, s.DBSource())
	if err != nil {
		return Manifest{}, err
	}
	if err = errors.Join(populate(ctx, db, s, m), db.Close()); err != nil {
		return Manifest{}, err
	}
	if err = snapshotDB(ctx, s, false); err != nil {
		return Manifest{}, err
	}
	if err = os.WriteFile(filepath.Join(s.dir, "fixture-id"), []byte(m.Checksum), 0600); err != nil {
		return Manifest{}, err
	}
	return m, coldFixture(ctx, s)
}

func coldFixture(ctx context.Context, s *Stack) error {
	return s.StartApp(ctx)
}

type fixtureRow struct {
	Name  string `json:"name"`
	Count int    `json:"artifact_count"`
}

func verifyRows(rows []fixtureRow, m Manifest, role string) error {
	expected := maps.Clone(m.Counts)
	if role == "restricted" {
		expected = map[string]int{}
		for _, name := range m.Visible {
			expected[name] = m.Counts[name]
		}
	}
	for _, r := range rows {
		n, ok := expected[r.Name]
		if !ok || n != r.Count {
			return fmt.Errorf("%s: wrong project visibility or version count", role)
		}
		delete(expected, r.Name)
	}
	if len(expected) != 0 {
		return fmt.Errorf("%s: missing %d projects", role, len(expected))
	}
	return nil
}

func verifyRole(ctx context.Context, s *Stack, m Manifest, role string) error {
	user, pw := fixtureCredentials(s, role)
	data, _ := json.Marshal(map[string]string{"username": user, "password": pw})
	client := &http.Client{Timeout: 60 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	token := ""
	request := func(method, path string, body io.Reader, dst any) error {
		req, err := http.NewRequestWithContext(ctx, method, s.URL+"/api/v1/"+path, body)
		if err != nil {
			return err
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		} else {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if dst == nil && (resp.StatusCode == 403 || resp.StatusCode == 404) {
			return nil
		}
		if resp.StatusCode != 200 || dst == nil {
			return fmt.Errorf("%s %s: unexpected HTTP %d", role, path, resp.StatusCode)
		}
		return json.NewDecoder(resp.Body).Decode(dst)
	}
	var login struct{ Token string }
	if err := request("POST", "auth/login", bytes.NewReader(data), &login); err != nil {
		return err
	}
	token = login.Token
	if token == "" {
		return errors.New("fixture login returned no token")
	}
	var rows []fixtureRow
	if err := request("GET", "projects", nil, &rows); err != nil {
		return err
	}
	if err := verifyRows(rows, m, role); err != nil {
		return err
	}
	if role == "restricted" {
		return request("GET", "projects/"+fixtureName(1), nil, nil)
	}
	return nil
}

func Verify(ctx context.Context, s *Stack, want Manifest) error {
	if err := checkFixture(s, want); err != nil {
		return err
	}
	for _, role := range []string{"admin", "restricted"} {
		if err := verifyRole(ctx, s, want, role); err != nil {
			return err
		}
	}
	blobs, err := storage.NewS3(ctx, s.BlobConfig())
	if err != nil {
		return err
	}
	for key, data := range fixtureContent(want.Dataset).objects() {
		r, err := blobs.Get(ctx, key)
		if err != nil {
			return err
		}
		b, err := io.ReadAll(io.LimitReader(r, int64(len(data))+1))
		r.Close()
		if err != nil || fixtureHash(b) != fixtureHash(data) {
			return errors.New("fixture object digest mismatch")
		}
	}
	return Restore(ctx, s, want)
}
