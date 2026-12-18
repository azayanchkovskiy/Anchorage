package perf

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"strings"
	"time"

	"anchorage/internal/registry/docker"
)

func layerReader(seed, n int64) io.Reader {
	var header bytes.Buffer
	size := n - 1536
	if err := tar.NewWriter(&header).WriteHeader(&tar.Header{Name: "payload", Mode: 0644, Size: size, Format: tar.FormatUSTAR}); err != nil {
		panic(err)
	}
	return io.MultiReader(&header, io.LimitReader(rand.New(rand.NewSource(seed)), size), bytes.NewReader(make([]byte, 1024)))
}

func verifyDigest(r io.Reader, want string, size int64) error {
	h := sha256.New()
	n, err := io.Copy(h, r)
	if err != nil {
		return err
	}
	if n != size || fmt.Sprintf("sha256:%x", h.Sum(nil)) != want {
		return errors.New("digest or length mismatch")
	}
	return nil
}

const transferBase = "/v2/perf-0000/bench/"
const binaryMedia = "application/octet-stream"

func imageManifest(seed int64, digest string, n int64) ([]byte, []byte) {
	cfg := []byte(fmt.Sprintf(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[%q]},"config":{"Labels":{"perf":"%d"}}}`, digest, seed))
	ref := "sha256:" + fixtureHash(cfg)
	mf := []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":%q,"size":%d},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":%q,"size":%d}]}`, docker.MediaTypeOCIManifest, ref, len(cfg), digest, n))
	return cfg, mf
}

func (c *perfClient) uploadSmall(ctx context.Context, prefix string, data []byte) error {
	return c.do(ctx, exchange{name: prefix, method: "POST", path: transferBase + "blobs/uploads/?digest=sha256:" + fixtureHash(data), media: binaryMedia, body: bytes.NewReader(data), size: int64(len(data)), status: 201})
}

func (c *perfClient) publish(ctx context.Context, prefix, tag string, cfg, mf []byte) error {
	if err := c.uploadSmall(ctx, prefix+".config", cfg); err != nil {
		return err
	}
	return c.do(ctx, exchange{name: prefix + ".manifest", method: "PUT", path: transferBase + "manifests/" + tag, media: docker.MediaTypeOCIManifest, body: bytes.NewReader(mf), size: int64(len(mf)), status: 201})
}

func (c *perfClient) dockerTransfer(ctx context.Context, seed, n int64, tag string) error {
	h := sha256.New()
	if _, err := io.Copy(h, layerReader(seed, n)); err != nil {
		return err
	}
	dg := fmt.Sprintf("sha256:%x", h.Sum(nil))
	cfg, mf := imageManifest(seed, dg, n)
	blob := transferBase + "blobs/" + dg
	for _, mode := range []string{"new", "repeat"} {
		p := "docker." + mode + "."
		start := time.Now()
		if mode == "new" {
			path := transferBase + "blobs/uploads/"
			var loc string
			err := c.do(ctx, exchange{name: p + "post", method: "POST", path: path, status: 202, consume: func(r *http.Response) error {
				loc = r.Header.Get("Location")
				if !strings.HasPrefix(loc, path) || len(loc) == len(path) {
					return errors.New("invalid upload location")
				}
				return nil
			}})
			if err != nil {
				return err
			}
			if err = c.do(ctx, exchange{name: p + "patch", method: "PATCH", path: loc, media: binaryMedia, body: layerReader(seed, n), size: n, status: 202}); err != nil {
				return err
			}
			if err = c.do(ctx, exchange{name: p + "put", method: "PUT", path: loc + "?digest=" + dg, media: binaryMedia, status: 201, consume: func(r *http.Response) error {
				if r.Header.Get("Docker-Content-Digest") != dg {
					return errors.New("server digest mismatch")
				}
				return nil
			}}); err != nil {
				return err
			}
		} else {
			if err := c.do(ctx, exchange{name: p + "head", method: "HEAD", path: blob, status: 200, consume: func(r *http.Response) error {
				if r.ContentLength != n || r.Header.Get("Docker-Content-Digest") != dg {
					return errors.New("missing layer")
				}
				return nil
			}}); err != nil {
				return err
			}
		}
		if err := c.publish(ctx, p+"push", tag, cfg, mf); err != nil {
			return err
		}
		v := c.sample(p+"push_total", start)
		v.Status = 201
		v.Bytes = int64(len(cfg) + len(mf))
		if mode == "new" {
			v.Bytes += n
		}
		c.emit(v)
		start = time.Now()
		for _, part := range []struct {
			name, path, ref string
			size            int64
		}{
			{"manifest", transferBase + "manifests/" + tag, "sha256:" + fixtureHash(mf), int64(len(mf))},
			{"config", transferBase + "blobs/sha256:" + fixtureHash(cfg), "sha256:" + fixtureHash(cfg), int64(len(cfg))},
			{"download", blob, dg, n},
		} {
			if err := c.do(ctx, exchange{name: p + part.name, method: "GET", path: part.path, status: 200, consume: func(r *http.Response) error { return verifyDigest(r.Body, part.ref, part.size) }}); err != nil {
				return err
			}
		}
		v = c.sample(p+"pull_total", start)
		v.Status = 200
		v.Bytes = n + int64(len(cfg)+len(mf))
		c.emit(v)
	}
	return nil
}

func writeVersions(ctx context.Context, s *Stack, sc Scenario, stop <-chan struct{}, emit func(Sample)) error {
	sc.Role = "admin"
	sc.Token = ""
	c, err := newClient(s, sc, sc.Clients, emit)
	if err != nil {
		return err
	}
	defer c.http.CloseIdleConnections()
	layer := make([]byte, 1024)
	if err = c.uploadSmall(ctx, "write.layer", layer); err != nil {
		return err
	}
	for i := 0; ; i++ {
		start := time.Now()
		tag := fmt.Sprintf("bench-%d", i)
		cfg, mf := imageManifest(s.Config.Seed+int64(i), "sha256:"+fixtureHash(layer), int64(len(layer)))
		if err = c.publish(ctx, "write", tag, cfg, mf); err != nil {
			return err
		}
		if err = c.awaitVisible(ctx, tag, mf); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-stop:
			return nil
		case <-time.After(max(0, 5*time.Second-time.Since(start))):
		}
	}
}

func RunTransfer(ctx context.Context, s *Stack, sc Scenario, emit func(Sample)) error {
	if sc.Role == "" {
		sc.Role = "admin"
	}
	if sc.Role != "admin" || sc.Repeats < 0 || sc.Clients > 1 || sc.Route != "" && sc.Route != "docker" && sc.Route != "npm" {
		return errors.New("invalid transfer scenario")
	}
	if sc.SizeMiB == 0 {
		sc.SizeMiB = 1
	}
	if sc.SizeMiB != 1 && sc.SizeMiB != 50 && sc.SizeMiB != 500 {
		return errors.New("invalid transfer size")
	}
	c, err := newClient(s, sc, 0, emit)
	if err != nil {
		return err
	}
	defer c.http.CloseIdleConnections()
	for i := 0; i < max(1, sc.Repeats); i++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		seed := s.Config.Seed + int64(i)
		if sc.Route != "npm" {
			if err = c.dockerTransfer(ctx, seed, int64(sc.SizeMiB)<<20, fmt.Sprintf("bench-%d-%d", sc.SizeMiB, i)); err != nil {
				return err
			}
		}
		if sc.Route != "docker" {
			if err = c.npmTransfer(ctx, i); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *perfClient) awaitVisible(ctx context.Context, tag string, mf []byte) error {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	name := "write.first_read"
	for {
		found := false
		x := exchange{name: name, method: "GET", path: transferBase + "manifests/" + tag, status: 200, allowMissing: true, consume: func(r *http.Response) error {
			data, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			found = bytes.Equal(data, mf)
			return err
		}}
		err := c.do(ctx, x)
		if err != nil && ctx.Err() == nil {
			return err
		}
		if found || ctx.Err() != nil {
			v := c.sample("write.visible", start)
			if found {
				v.Status = 200
			} else {
				v.Error = "not_visible"
			}
			c.emit(v)
			return ctx.Err()
		}
		name = "write.poll"
		select {
		case <-ctx.Done():
			v := c.sample("write.visible", start)
			v.Error = "not_visible"
			c.emit(v)
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}
