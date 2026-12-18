package perf

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"

	"anchorage/internal/storage"
)

func checkFixture(s *Stack, want Manifest) error {
	expected, err := fixtureManifest(want.Dataset)
	if err != nil || !reflect.DeepEqual(expected, want) {
		return errors.New("invalid fixture manifest")
	}
	id, err := os.ReadFile(filepath.Join(s.dir, "fixture-id"))
	if err != nil || string(id) != want.Checksum {
		return errors.New("fixture does not match stack snapshot")
	}
	return nil
}

func Restore(ctx context.Context, s *Stack, want Manifest) error {
	if err := checkFixture(s, want); err != nil {
		return err
	}
	if err := s.StopApp(ctx); err != nil {
		return err
	}
	if err := snapshotDB(ctx, s, true); err != nil {
		return err
	}
	if err := resetFixtureObjects(ctx, s, want); err != nil {
		return err
	}
	return coldFixture(ctx, s)
}

func resetFixtureObjects(ctx context.Context, s *Stack, m Manifest) error {
	d, err := storage.NewS3(ctx, s.BlobConfig())
	if err != nil {
		return err
	}
	existing, err := d.List(ctx, "")
	if err != nil {
		return err
	}
	expected := fixtureContent(m.Dataset).objects()
	for _, key := range existing {
		if _, ok := expected[key]; !ok {
			if err = d.Delete(ctx, key); err != nil {
				return err
			}
		}
	}
	for key, data := range expected {
		if err = d.Put(ctx, key, bytes.NewReader(data), int64(len(data))); err != nil {
			return err
		}
	}
	return nil
}

func snapshotDB(ctx context.Context, s *Stack, restore bool) error {
	if s.Config.DB == "postgres" {
		args := []string{"exec", "-T", "postgres", "psql", "-X", "-U", "anchorage", "-d", "postgres", "-v", "ON_ERROR_STOP=1"}
		if restore {
			args = append(args, "-c", "DROP DATABASE IF EXISTS anchorage", "-c", "CREATE DATABASE anchorage TEMPLATE perf_seed")
		} else {
			args = append(args, "-c", "CREATE DATABASE perf_seed TEMPLATE anchorage")
		}
		_, err := s.compose(ctx, args...)
		return err
	}
	from, to := s.DBSource(), filepath.Join(s.dir, "fixture.db")
	if restore {
		from, to = to, from
	}
	src, err := os.Open(from)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(to, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = io.Copy(dst, src)
	if err = errors.Join(err, dst.Close()); err != nil {
		return err
	}
	if restore {
		for _, ext := range []string{"-shm", "-wal", "-journal"} {
			if err = os.Remove(to + ext); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}
