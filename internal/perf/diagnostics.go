package perf

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

type ProcessSample struct {
	AtNS      int64 `json:"at_ns"`
	CPUTimeNS int64 `json:"cpu_time_ns"`
	RSSBytes  int64 `json:"rss_bytes"`
}

type workload struct {
	SQLCount     int64 `json:"sql_count"`
	SQLNS        int64 `json:"sql_ns"`
	WaitCount    int64 `json:"wait_count"`
	WaitNS       int64 `json:"wait_ns"`
	S3Count      int64 `json:"s3_count"`
	S3NS         int64 `json:"s3_ns"`
	S3ReadBytes  int64 `json:"s3_read_bytes"`
	HandlerCount int64 `json:"handler_count"`
	HandlerNS    int64 `json:"handler_ns"`
}

type Counters struct {
	workload
	Diagnostic   bool            `json:"diagnostic"`
	Process      []ProcessSample `json:"process"`
	CPUTimeNS    int64           `json:"cpu_time_ns"`
	PeakRSSBytes int64           `json:"peak_rss_bytes"`
	ClientNS     int64           `json:"client_ns"`
}

func diagRead(ctx context.Context, s *Stack, app string) (workload, error) {
	raw, err := s.docker(ctx, "exec", app, "sh", "-ec", `rm -f /tmp/perf.json; kill -USR1 1; for n in $(seq 1 200); do if test -f /tmp/perf.json; then cat /tmp/perf.json; exit 0; fi; sleep 0.01; done; exit 1`)
	if err != nil {
		return workload{}, err
	}
	var w workload
	if err = json.Unmarshal([]byte(raw), &w); err != nil {
		return workload{}, errors.New("invalid diagnostic snapshot")
	}
	return w, nil
}

func (c *Counters) diff(a, b workload) error {
	c.workload = workload{b.SQLCount - a.SQLCount, b.SQLNS - a.SQLNS, b.WaitCount - a.WaitCount, b.WaitNS - a.WaitNS, b.S3Count - a.S3Count, b.S3NS - a.S3NS, b.S3ReadBytes - a.S3ReadBytes, b.HandlerCount - a.HandlerCount, b.HandlerNS - a.HandlerNS}
	if min(c.SQLCount, c.SQLNS, c.WaitCount, c.WaitNS, c.S3Count, c.S3NS, c.S3ReadBytes, c.HandlerCount, c.HandlerNS) < 0 || c.HandlerCount == 0 {
		return errors.New("missing or reset diagnostic counters")
	}
	return nil
}

func (c *Counters) process(ctx context.Context, s *Stack, app string) error {
	raw, err := s.docker(ctx, "exec", app, "awk", `FILENAME=="/proc/1/stat"{cpu=$14+$15} /^VmRSS:/{print cpu,$2}`, "/proc/1/stat", "/proc/1/status")
	if err != nil {
		return err
	}
	var v ProcessSample
	if _, err = fmt.Sscan(raw, &v.CPUTimeNS, &v.RSSBytes); err != nil || v.RSSBytes <= 0 {
		return errors.New("invalid process snapshot")
	}
	v.AtNS = time.Now().UnixNano()
	v.CPUTimeNS *= int64(time.Second) / 100
	v.RSSBytes *= 1024
	c.Process = append(c.Process, v)
	c.PeakRSSBytes = max(c.PeakRSSBytes, v.RSSBytes)
	c.CPUTimeNS = v.CPUTimeNS - c.Process[0].CPUTimeNS
	if c.CPUTimeNS < 0 {
		return errors.New("process CPU reset")
	}
	return nil
}

func CaptureAround(ctx context.Context, s *Stack, run func() error) (Counters, error) {
	c := Counters{Diagnostic: s.Config.Diagnostic}
	app, err := s.compose(ctx, "ps", "-q", "app")
	if err != nil || app == "" {
		return c, errors.New("benchmark app unavailable")
	}
	var before workload
	if c.Diagnostic {
		before, err = diagRead(ctx, s, app)
		if err != nil {
			return c, err
		}
	}
	if err = c.process(ctx, s, app); err != nil {
		return c, err
	}
	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				done <- nil
				return
			case <-ctx.Done():
				done <- ctx.Err()
				return
			case <-ticker.C:
				if e := c.process(ctx, s, app); e != nil {
					done <- e
					return
				}
			}
		}
	}()
	start := time.Now()
	runErr := run()
	elapsed := time.Since(start)
	close(stop)
	err = <-done
	c.ClientNS = elapsed.Nanoseconds()
	if err = errors.Join(err, c.process(ctx, s, app)); err != nil {
		return c, errors.Join(runErr, err)
	}
	if c.Diagnostic {
		after, e := diagRead(ctx, s, app)
		if e != nil {
			return c, errors.Join(runErr, e)
		}
		err = c.diff(before, after)
	}
	return c, errors.Join(runErr, err)
}

func Capture(ctx context.Context, s *Stack, sc Scenario) (Counters, error) {
	return captureHTTP(ctx, s, sc, func(Sample) {})
}

func captureHTTP(ctx context.Context, s *Stack, sc Scenario, emit func(Sample)) (Counters, error) {
	var c Counters
	err := withHTTPClients(ctx, s, sc, emit, func(run func() error) error {
		var err error
		c, err = CaptureAround(ctx, s, run)
		return err
	})
	return c, err
}
