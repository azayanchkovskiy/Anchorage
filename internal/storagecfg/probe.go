package storagecfg

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"

	"anchorage/internal/storage"
)

// TestReport is the result of a connection check.
type TestReport struct {
	OK        bool         `json:"ok"`
	LatencyMS int64        `json:"latency_ms"`
	Checks    []Check      `json:"checks"`
	Error     string       `json:"error,omitempty"`
	Mount     *MountReport `json:"mount,omitempty"`
}

func (r *TestReport) add(name string, ok bool, detail string) bool {
	r.Checks = append(r.Checks, Check{Name: name, OK: ok, Detail: detail})
	if !ok && r.Error == "" {
		r.Error = name + ": " + detail
	}
	return ok
}

// probePrefix holds the short-lived objects written by connection checks.
const probePrefix = ".anchorage-probe/"

// TestTimeout bounds one connection check.
var TestTimeout = 30 * time.Second

// TestBackend connects to a backend and writes, reads back, lists and
// deletes a probe object. For NFS the mount is verified first; mountOnly
// stops there.
func TestBackend(ctx context.Context, kind string, s Settings, mountOnly bool) TestReport {
	ctx, cancel := withTimeout(ctx, TestTimeout)
	defer cancel()
	r := TestReport{}
	if kind == KindNFS {
		m := VerifyMount(s.MountPath, s.Server, s.Export)
		r.Mount = &m
		r.Checks = append(r.Checks, m.Checks...)
		if !m.OK {
			r.Error = m.Error
			return r
		}
		if mountOnly {
			r.OK = true
			return r
		}
	}
	start := time.Now()
	d, err := openDriver(ctx, kind, s)
	if !r.add("Подключение", err == nil, connectDetail(err, time.Since(start))) {
		return r
	}
	defer closeDriver(d)
	r.OK, r.LatencyMS = probe(ctx, d, &r)
	return r
}

func connectDetail(err error, dur time.Duration) string {
	if err != nil {
		return Humanize(err)
	}
	return fmt.Sprintf("за %d мс", dur.Milliseconds())
}

// probe runs write/read/delete on d and returns success and the average
// latency of the operations.
func probe(ctx context.Context, d storage.Driver, r *TestReport) (bool, int64) {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	key := probePrefix + hex.EncodeToString(b)
	data := []byte("anchorage storage probe " + hex.EncodeToString(b) + "\n")
	var total time.Duration
	timed := func(fn func() error) error {
		t := time.Now()
		err := fn()
		total += time.Since(t)
		return err
	}
	ms := func() string { return fmt.Sprintf("за %d мс", total.Milliseconds()) }

	err := timed(func() error { return d.Put(ctx, key, bytes.NewReader(data), int64(len(data))) })
	if !r.add("Запись", err == nil, errOr(err, "пробный объект записан")) {
		return false, 0
	}
	defer d.Delete(context.WithoutCancel(ctx), key) //nolint:errcheck // best effort cleanup
	err = timed(func() error {
		rc, err := d.Get(ctx, key)
		if err != nil {
			return err
		}
		defer rc.Close()
		got, err := io.ReadAll(rc)
		if err != nil {
			return err
		}
		if !bytes.Equal(got, data) {
			return errors.New("прочитанные данные не совпадают с записанными")
		}
		return nil
	})
	if !r.add("Чтение", err == nil, errOr(err, "данные совпадают")) {
		return false, 0
	}
	err = timed(func() error {
		keys, err := d.List(ctx, probePrefix)
		if err != nil {
			return err
		}
		for _, k := range keys {
			if k == key {
				return nil
			}
		}
		return errors.New("записанный объект не виден в списке")
	})
	if !r.add("Список объектов", err == nil, errOr(err, "объект виден в списке")) {
		return false, 0
	}
	err = timed(func() error {
		if err := d.Delete(ctx, key); err != nil {
			return err
		}
		if _, err := d.Stat(ctx, key); !errors.Is(err, storage.ErrNotFound) {
			return fmt.Errorf("объект не удалился: %v", err)
		}
		return nil
	})
	if !r.add("Удаление", err == nil, errOr(err, ms())) {
		return false, 0
	}
	return true, total.Milliseconds() / 4
}

func errOr(err error, ok string) string {
	if err != nil {
		return Humanize(err)
	}
	return ok
}
