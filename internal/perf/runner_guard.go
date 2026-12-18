package perf

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"

	"gopkg.in/yaml.v3"
)

func lockRun(dir string) (*os.File, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("cannot exclusively lock benchmark directory: %w", err)
	}
	return f, nil
}

func dependencyImages(ctx context.Context, s *Stack, cells []cell, resume bool) (map[string]string, error) {
	raw, err := os.ReadFile("scripts/perf/compose.yaml")
	if err != nil {
		return nil, err
	}
	var spec struct {
		Services map[string]struct{ Image string }
	}
	if err = yaml.Unmarshal(raw, &spec); err != nil {
		return nil, err
	}
	wanted := map[string]bool{"app-base": true, "gateway": true, "seaweedfs": true}
	for _, c := range cells {
		if c.DB == "postgres" {
			wanted["postgres"] = true
		}
	}
	ids := map[string]string{}
	for name := range wanted {
		tag, format := spec.Services[name].Image, "{{.Id}}"
		if name == "app-base" {
			tag, format = "alpine:3.20", "{{index .RootFS.Layers 0}}"
		}
		if tag == "" {
			return nil, errors.New("missing image declaration")
		}
		inspect := func() (string, error) { return s.docker(ctx, "image", "inspect", "--format", format, tag) }
		id, err := inspect()
		if err != nil && !resume {
			if _, err = s.docker(ctx, "pull", tag); err != nil {
				return nil, err
			}
			id, err = inspect()
		}
		if err != nil || id == "" {
			return nil, fmt.Errorf("cannot pin %s image", name)
		}
		ids[name] = id
	}
	return ids, nil
}

func checkImages(actual, expected map[string]string, db string) error {
	required := []string{"app-base", "gateway", "seaweedfs"}
	if db == "postgres" {
		required = append(required, "postgres")
	}
	for _, key := range required {
		if expected[key] == "" || actual[key] != expected[key] {
			return fmt.Errorf("changed or missing %s image", key)
		}
	}
	return nil
}
