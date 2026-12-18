package docker

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"
)

type downloadLimiter struct {
	lastReport, lastRejection atomic.Int64
	slots, queue              chan struct{}
	wait                      time.Duration
	waited, rejected          atomic.Uint64
}

var errLayerBusy = errors.New("layer download queue busy")

func (l *downloadLimiter) take(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case l.slots <- struct{}{}:
		return nil
	default:
	}
	select {
	case l.queue <- struct{}{}:
	default:
		l.rejected.Add(1)
		return errLayerBusy
	}
	defer func() { <-l.queue }()
	l.waited.Add(1)
	timer := time.NewTimer(l.wait)
	defer timer.Stop()
	select {
	case <-timer.C:
		l.rejected.Add(1)
		return errLayerBusy
	case l.slots <- struct{}{}:
		if err := ctx.Err(); err != nil {
			l.release()
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l *downloadLimiter) release() { <-l.slots }

func (l *downloadLimiter) report(ctx context.Context, log *slog.Logger, rejected bool) {
	if log == nil {
		return
	}
	now := time.Now().Unix()
	stamp := &l.lastReport
	if rejected {
		stamp = &l.lastRejection
	}
	last := stamp.Load()
	if now-last >= 60 && stamp.CompareAndSwap(last, now) {
		log.InfoContext(ctx, "S3 layer downloads", "rejected", rejected, "limit", cap(l.slots), "active", len(l.slots), "queued", len(l.queue), "waited_total", l.waited.Load(), "rejected_total", l.rejected.Load())
	}
}
