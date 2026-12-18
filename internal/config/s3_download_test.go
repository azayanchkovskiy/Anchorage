package config

import (
	"os"
	"testing"
	"time"
)

func TestDownloadSettings(t *testing.T) {
	c := Default().Storage.S3
	if c.DownloadLimit != 0 || c.DownloadQueue != 64 || c.DownloadWait != 15*time.Second {
		t.Fatal("defaults")
	}
	path := t.TempDir() + "/test.yml"
	if err := os.WriteFile(path, []byte("storage:\n  s3:\n    download_limit: 2\n    download_queue: 0\n    download_wait: 1s\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"ANCHORAGE_S3_DOWNLOAD_WAIT", "ANCHORAGE_S3_DOWNLOAD_QUEUE"} {
		t.Setenv(key, "")
		if err := os.Unsetenv(key); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("ANCHORAGE_S3_DOWNLOAD_LIMIT", "4")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	c = cfg.Storage.S3
	if c.DownloadLimit != 4 || c.DownloadQueue != 0 || c.DownloadWait != time.Second {
		t.Fatal("override")
	}
	for k, v := range map[string]string{"LIMIT": "invalid", "QUEUE": "-1", "WAIT": "0s"} {
		t.Run(k, func(t *testing.T) {
			t.Setenv("ANCHORAGE_S3_DOWNLOAD_"+k, v)
			if _, err := Load(path); err == nil {
				t.Fatal("invalid setting accepted")
			}
		})
	}
}
