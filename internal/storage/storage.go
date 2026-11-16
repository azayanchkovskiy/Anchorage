// Package storage abstracts blob storage (local filesystem or S3-compatible).
// Keys are slash-separated relative paths, e.g. "docker/blobs/sha256/ab/abcd...".
package storage

import (
	"context"
	"errors"
	"io"
	"time"
)

var ErrNotFound = errors.New("storage: not found")

type Info struct {
	Key     string
	Size    int64
	ModTime time.Time
}

type Driver interface {
	// Name returns the driver name ("filesystem", "s3").
	Name() string
	// Put stores r under key, replacing any existing object. size may be -1 if unknown.
	Put(ctx context.Context, key string, r io.Reader, size int64) error
	// Get opens the object; returns ErrNotFound if absent.
	Get(ctx context.Context, key string) (io.ReadCloser, error)
	// Stat returns object info; returns ErrNotFound if absent.
	Stat(ctx context.Context, key string) (Info, error)
	// Delete removes the object; deleting a missing key is not an error.
	Delete(ctx context.Context, key string) error
	// List returns all keys under prefix (recursive).
	List(ctx context.Context, prefix string) ([]string, error)
}
