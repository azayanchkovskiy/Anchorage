package store

import (
	"context"
	"time"
)

// retentionBatch bounds one DELETE so the single SQLite writer is not held
// for long by the retention worker.
const retentionBatch = 5000

// deleteInBatches runs a "DELETE ... WHERE id IN (SELECT id ... LIMIT ?)"
// statement until it deletes nothing, and returns the total.
func (s *Store) deleteInBatches(ctx context.Context, q string, args ...any) (int64, error) {
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		res, err := s.DB.ExecContext(ctx, q, append(args, retentionBatch)...)
		if err != nil {
			return total, err
		}
		n, _ := res.RowsAffected()
		total += n
		if n < retentionBatch {
			return total, nil
		}
	}
}

// DeleteAuditBefore removes audit entries older than before.
func (s *Store) DeleteAuditBefore(ctx context.Context, before time.Time) (int64, error) {
	return s.deleteInBatches(ctx, `DELETE FROM audit_log WHERE id IN (SELECT id FROM audit_log WHERE at < ? LIMIT ?)`,
		before.UTC().Truncate(time.Second))
}

// DeleteScanReportsBefore removes finished scan reports (and their
// findings) finished before `before`, except the newest report of each
// artifact and the newest successful one (the pull policy and the UI use
// them). Pending and running reports are never removed.
func (s *Store) DeleteScanReportsBefore(ctx context.Context, before time.Time) (int64, error) {
	return s.deleteInBatches(ctx, `DELETE FROM scan_reports WHERE id IN (
		SELECT id FROM scan_reports
		 WHERE status IN (?,?) AND COALESCE(finished_at, created_at) < ?
		   AND id NOT IN (SELECT MAX(id) FROM scan_reports GROUP BY artifact_id)
		   AND id NOT IN (SELECT MAX(id) FROM scan_reports WHERE status=? GROUP BY artifact_id)
		 LIMIT ?)`, ScanSuccess, ScanError, before.UTC().Truncate(time.Second), ScanSuccess)
}

// DeleteNotifyLogBefore removes notification log entries older than before.
func (s *Store) DeleteNotifyLogBefore(ctx context.Context, before time.Time) (int64, error) {
	return s.deleteInBatches(ctx, `DELETE FROM notification_log WHERE id IN (SELECT id FROM notification_log WHERE at < ? LIMIT ?)`,
		before.UTC().Truncate(time.Second))
}
