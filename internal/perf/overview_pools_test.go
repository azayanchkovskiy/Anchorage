package perf

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"golang.org/x/sync/errgroup"
)

func TestPoolSamples(t *testing.T) {
	var p poolCounters
	if err := p.add("1000 2000 100", "2000 1000 200"); err != nil {
		t.Fatal(err)
	}
	if err := p.add("5000 1200 100", "3000 1300 200"); err != nil {
		t.Fatal(err)
	}
	if p.CPUUsec != 5000 || p.WorkingSet != 2700 || p.PostgresUsec != 1000 || p.PostgresPeak != 1100 {
		t.Fatal(p)
	}
	if p.add("100 500 0", "4000 300 0") == nil {
		t.Fatal("counter reset")
	}
	for _, invalid := range []string{"", "10 0 0", "10 5 6", "-1 5 0"} {
		var q poolCounters
		if q.add(invalid, "") == nil {
			t.Fatal(invalid)
		}
	}
}

type poolSample struct {
	CPU      int64 `json:"cpu_us"`
	Memory   int64 `json:"working_set_bytes"`
	PgCPU    int64 `json:"pg_cpu_us"`
	PgMemory int64 `json:"pg_working_set_bytes"`
	At       int64 `json:"time_ns"`
}
type poolCounters struct {
	Samples      []poolSample `json:"samples"`
	CPUUsec      int64        `json:"total_cpu_us"`
	WorkingSet   int64        `json:"total_peak_bytes"`
	PostgresUsec int64        `json:"pg_cpu_us"`
	PostgresPeak int64        `json:"pg_peak_bytes"`
}

func parsePoolSample(s string) (int64, int64, error) {
	var cpu, current, inactive int64
	if _, err := fmt.Sscan(s, &cpu, &current, &inactive); err != nil || cpu < 0 || inactive < 0 || current <= inactive {
		return 0, 0, errors.New("invalid cgroup sample")
	}
	return cpu, current - inactive, nil
}

func (p *poolCounters) add(app, pg string) error {
	var v poolSample
	var err error
	v.At = time.Now().UnixNano()
	v.CPU, v.Memory, err = parsePoolSample(app)
	if err != nil {
		return err
	}
	if pg != "" {
		v.PgCPU, v.PgMemory, err = parsePoolSample(pg)
		if err != nil {
			return err
		}
	}
	if n := len(p.Samples); n > 0 {
		prev := p.Samples[n-1]
		if v.CPU < prev.CPU || v.PgCPU < prev.PgCPU {
			return errors.New("container restarted")
		}
	}
	p.Samples = append(p.Samples, v)
	p.PostgresUsec = v.PgCPU - p.Samples[0].PgCPU
	p.CPUUsec = v.CPU - p.Samples[0].CPU + p.PostgresUsec
	p.PostgresPeak = max(p.PostgresPeak, v.PgMemory)
	p.WorkingSet = max(p.WorkingSet, v.Memory+v.PgMemory)
	return nil
}

func (p *poolCounters) capture(ctx context.Context, s *Stack, run func() error) error {
	return p.captureService(ctx, s, "app", run)
}

func (p *poolCounters) captureService(ctx context.Context, s *Stack, service string, run func() error) error {
	ids := map[string]string{}
	for _, name := range []string{service, "postgres"} {
		if name == "postgres" && (service != "app" || s.Config.DB != "postgres") {
			continue
		}
		id, err := s.compose(ctx, "ps", "-q", name)
		if err != nil || id == "" {
			return fmt.Errorf("missing %s container", name)
		}
		ids[name] = id
	}
	sample := func() error {
		var group errgroup.Group
		var a, b string
		for name, id := range ids {
			group.Go(func() error {
				raw, err := s.docker(ctx, "exec", id, "awk", `$1=="usage_usec"{u=$2} FILENAME=="/sys/fs/cgroup/memory.current"{m=$1} $1=="inactive_file"{i=$2} END{print u,m,i}`, "/sys/fs/cgroup/cpu.stat", "/sys/fs/cgroup/memory.current", "/sys/fs/cgroup/memory.stat")
				if err != nil || raw == "" {
					return fmt.Errorf("read cgroup for %s: %v", name, err)
				}
				if name == service {
					a = raw
				} else {
					b = raw
				}
				return nil
			})
		}
		if err := group.Wait(); err != nil {
			return err
		}
		return p.add(a, b)
	}
	if err := sample(); err != nil {
		return err
	}
	done := make(chan error, 1)
	stop := make(chan struct{})
	go func() {
		tick := time.NewTicker(250 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				done <- nil
				return
			case <-tick.C:
				if err := sample(); err != nil {
					done <- err
					return
				}
			}
		}
	}()
	err := run()
	close(stop)
	monitorErr := <-done
	return errors.Join(err, monitorErr, sample())
}
