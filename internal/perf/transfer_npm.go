package perf

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

func (c *perfClient) npmTransfer(ctx context.Context, index int) error {
	const root = "/repository/npm/perf-npm/"
	if index == 0 {
		if err := c.login(ctx); err != nil {
			return err
		}
		if err := c.do(ctx, exchange{name: "npm.create", method: "POST", path: "/api/v1/projects", media: "application/json", body: strings.NewReader(`{"name":"perf-npm","kind":"packages"}`), status: 201}); err != nil {
			return err
		}
	}
	return c.npmPackage(ctx, index, "perf-package")
}

func (c *perfClient) npmPackage(ctx context.Context, index int, name string) error {
	const root = "/repository/npm/perf-npm/"
	dir, err := os.MkdirTemp(c.stack.dir, "npm-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	src := filepath.Join(dir, "src")
	dst := filepath.Join(dir, "dst")
	for _, path := range []string{src, dst} {
		if err = os.Mkdir(path, 0700); err != nil {
			return err
		}
	}
	version := fmt.Sprintf("1.0.%d", index)
	pkg := fmt.Sprintf(`{"name":%q,"version":%q,"license":"MIT"}`, name, version)
	payload := make([]byte, 1<<20)
	if _, err = io.ReadFull(layerReader(c.stack.Config.Seed+int64(index), int64(len(payload))), payload); err != nil {
		return err
	}
	for name, body := range map[string][]byte{"package.json": []byte(pkg), "payload.bin": payload} {
		if err = os.WriteFile(filepath.Join(src, name), body, 0600); err != nil {
			return err
		}
	}
	if err = os.WriteFile(filepath.Join(dst, "package.json"), []byte("{}"), 0600); err != nil {
		return err
	}
	var sent, received atomic.Int64
	auth := base64.StdEncoding.EncodeToString([]byte("bench:" + secret()))
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, root) || r.Header.Get("Authorization") != "Basic "+auth || r.Method != "GET" && r.Method != "PUT" {
			w.WriteHeader(403)
			return
		}
		count := &countReader{ReadCloser: r.Body}
		req, err := http.NewRequestWithContext(r.Context(), r.Method, c.stack.URL+r.URL.RequestURI(), count)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		req.ContentLength = r.ContentLength
		req.Header.Set("Accept", r.Header.Get("Accept"))
		req.Header.Set("Content-Type", r.Header.Get("Content-Type"))
		req.SetBasicAuth(fixtureCredentials(c.stack, "admin"))
		res, err := c.http.Do(req)
		if err != nil {
			w.WriteHeader(502)
			return
		}
		defer res.Body.Close()
		if r.Method == "PUT" {
			sent.Add(count.n.Load())
		}
		w.Header().Set("Content-Type", res.Header.Get("Content-Type"))
		if r.Method == "GET" && strings.HasSuffix(r.URL.Path, ".tgz") {
			w.WriteHeader(res.StatusCode)
			n, _ := io.Copy(w, res.Body)
			received.Add(n)
			return
		}
		body, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
		if err != nil {
			w.WriteHeader(502)
			return
		}
		w.WriteHeader(res.StatusCode)
		w.Write(bytes.ReplaceAll(body, []byte(c.stack.URL+root), []byte("http://"+r.Host+root)))
	}))
	defer proxy.Close()
	registry := proxy.URL + root
	npmrc := filepath.Join(dir, "npmrc")
	if err = os.WriteFile(npmrc, []byte("registry="+registry+"\n"+strings.TrimPrefix(registry, "http:")+":_auth="+auth+"\n"), 0600); err != nil {
		return err
	}
	for _, op := range []string{"publish", "install"} {
		args := []string{op, "--ignore-scripts", "--no-audit", "--no-fund", "--fetch-retries=0", "--no-update-notifier", "--registry=" + registry, "--cache=" + filepath.Join(dir, op+"-cache")}
		work := src
		if op == "install" {
			args = append(args, name+"@"+version)
			work = dst
		}
		cmd := exec.CommandContext(ctx, "npm", args...)
		cmd.Dir = work
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "NPM_CONFIG_USERCONFIG=" + npmrc, "NPM_CONFIG_GLOBALCONFIG=/dev/null"}
		start := time.Now()
		err = cmd.Run()
		v := c.sample("npm."+op, start)
		v.Bytes = sent.Load()
		v.Status = 201
		if op == "install" {
			v.Bytes = received.Load()
			v.Status = 200
			got, readErr := os.ReadFile(filepath.Join(dst, "node_modules", name, "payload.bin"))
			if readErr != nil || !bytes.Equal(got, payload) {
				v.Error = "digest"
			}
		}
		if err != nil {
			v.Error = "npm_cli"
			v.Status = 0
		} else if v.Bytes == 0 {
			v.Error = "missing_transfer"
		}
		c.emit(v)
		if v.Error != "" {
			return errors.New(v.Scenario + ": " + v.Error)
		}
	}
	return nil
}
