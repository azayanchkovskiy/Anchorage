package perf

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"testing"
)

type overviewResources struct {
	Browser   Counters          `json:"browser"`
	PeakRSS   int64             `json:"observed_peak_rss_bytes"`
	HighWater int64             `json:"vmhwm_bytes"`
	Responses map[string]string `json:"responses"`
	API       []Sample          `json:"api"`
}

func overviewHighWater(ctx context.Context, s *Stack) (int64, error) {
	raw, err := s.compose(ctx, "exec", "-T", "app", "awk", `/^VmHWM:/{print $2}`, "/proc/1/status")
	if err != nil {
		return 0, err
	}
	var kb int64
	if _, err := fmt.Sscan(raw, &kb); err != nil || kb <= 0 {
		return 0, errors.New("missing Anchorage VmHWM")
	}
	return kb * 1024, nil
}

func (r *overviewResources) checkAPI(t *testing.T, s *Stack, sc Scenario, restricted bool) {
	t.Helper()
	r.Responses = map[string]string{}
	for _, role := range []string{"admin", "restricted"} {
		if role == "restricted" && !restricted {
			continue
		}
		sc.Role = role
		sc.Phase = "api"
		c, err := newClient(s, sc, 0, func(v Sample) {
			if v.Scenario == "ecosystems" {
				r.API = append(r.API, v)
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		defer c.http.CloseIdleConnections()
		if err := c.login(t.Context()); err != nil {
			t.Fatal(err)
		}
		repeats := sc.Repeats
		if role == "restricted" {
			repeats = 1
		}
		for range repeats {
			err = c.do(t.Context(), exchange{name: "ecosystems", method: "GET", path: "/api/v1/ecosystems", status: 200, consume: func(resp *http.Response) error {
				data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
				var rows []json.RawMessage
				if err != nil || json.Unmarshal(data, &rows) != nil || len(rows) != 5 {
					return errors.New("invalid ecosystems response")
				}
				digest := fmt.Sprintf("%x", sha256.Sum256(data))
				if old := r.Responses[role]; old != "" && old != digest {
					return errors.New("unstable ecosystems response")
				}
				r.Responses[role] = digest
				return nil
			}})
			if err != nil {
				t.Fatal(err)
			}
		}
	}
}
