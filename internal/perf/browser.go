package perf

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"time"
)

func RunBrowser(ctx context.Context, s *Stack, sc Scenario, emit func(Sample)) error {
	if _, err := newClient(s, sc, 0, emit); err != nil {
		return err
	}
	if sc.Clients < 0 || sc.Clients > 50 || sc.Repeats < 0 || sc.Repeats > 10 || sc.Route != "" {
		return errors.New("invalid browser scenario")
	}
	if err := checkFixture(s, sc.Manifest); err != nil {
		return err
	}
	user, password := fixtureCredentials(s, sc.Role)
	count := len(sc.Manifest.Counts)
	if sc.Role == "restricted" {
		count = len(sc.Manifest.Visible)
	}
	repeats := max(1, sc.Repeats)
	input, err := json.Marshal(map[string]any{"username": user, "password": password, "origin": s.URL, "count": count, "empty": sc.Manifest.Dataset.Versions == 0, "write": sc.Write, "repeats": repeats, "overviewTiming": sc.OverviewTiming})
	if err != nil {
		return err
	}
	root, err := command(ctx, "", localEnv(), "git", "rev-parse", "--show-toplevel")
	if err != nil {
		return err
	}
	emit = serialEmitter(emit)
	if sc.Clients > 1 || sc.Write {
		bg := sc
		bg.Clients = max(0, sc.Clients-1)
		stop, err := RunBackground(ctx, s, bg, func(v Sample) {
			v.Scenario = "background." + v.Scenario
			emit(v)
		})
		if err != nil {
			return err
		}
		return errors.Join(browserProcess(ctx, root, sc, s, input, repeats, emit), stop())
	}
	return browserProcess(ctx, root, sc, s, input, repeats, emit)
}

func browserProcess(ctx context.Context, root string, sc Scenario, s *Stack, input []byte, repeats int, emit func(Sample)) error {
	cmd := exec.CommandContext(ctx, "node", "run.mjs")
	cmd.Dir = filepath.Join(root, "scripts", "perf", "ui")
	cmd.Env = localEnv()
	cmd.Stdin = bytes.NewReader(input)
	cmd.WaitDelay = 5 * time.Second
	out, runErr := cmd.Output()
	steps := []string{"ui.login", "ui.overview", "ui.project", "ui.tab", "ui.images", "ui.return", "ui.reopen"}
	if sc.OverviewTiming {
		steps = []string{"ui.login", "ui.login_packages_ready", "ui.overview", "ui.packages_ready", "ui.project", "ui.tab", "ui.images", "ui.return", "ui.return_packages_ready", "ui.reopen"}
	}
	dec := json.NewDecoder(bytes.NewReader(out))
	dec.DisallowUnknownFields()
	n := 0
	var failures error
	for dec.More() {
		var v Sample
		if err := dec.Decode(&v); err != nil || v.Scenario != steps[n%len(steps)] || v.StartNS <= 0 || v.DurationNS <= 0 {
			return errors.New("invalid browser result")
		}
		v.Profile, v.Role, v.Series, v.Phase = s.Config.Profile, sc.Role, sc.Series, sc.Phase
		emit(v)
		n++
		if v.Error != "" || v.Status != 200 {
			failures = errors.Join(failures, fmt.Errorf("browser failed at %s (status %d)", v.Scenario, v.Status))
		}
	}
	if failures != nil {
		return failures
	}
	if runErr != nil {
		return fmt.Errorf("run Chromium benchmark (check Playwright installation): %w", runErr)
	}
	if n != repeats*len(steps) {
		return errors.New("incomplete browser measurements")
	}
	return nil
}
