package desktoperrors

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const (
	maxEvents     = 50_000
	deleteExpired = "DELETE FROM desktop_error_event WHERE occurred_at <= ?"
)

var ErrNotFound = errors.New("desktop error not found")

type Store struct {
	db *sql.DB
}

func Open(ctx context.Context, path string) (*Store, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("desktop error database path required")
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if err := s.init(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) init(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `
		PRAGMA busy_timeout = 5000;
		PRAGMA foreign_keys = ON;
		CREATE TABLE IF NOT EXISTS desktop_error_issue (
			id TEXT PRIMARY KEY,
			brand TEXT NOT NULL, module TEXT NOT NULL, action TEXT NOT NULL,
			code TEXT NOT NULL, error_type TEXT NOT NULL,
			status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','investigating','resolved','regressed')),
			resolved_at INTEGER
		);
		CREATE TABLE IF NOT EXISTS desktop_error_event (
			event_id TEXT PRIMARY KEY,
			issue_id TEXT NOT NULL REFERENCES desktop_error_issue(id),
			device_hash BLOB NOT NULL,
			occurred_at INTEGER NOT NULL,
			version TEXT NOT NULL, platform TEXT NOT NULL, severity TEXT NOT NULL,
			detail TEXT NOT NULL
		);
		CREATE INDEX IF NOT EXISTS desktop_error_by_issue ON desktop_error_event(issue_id, occurred_at);
		CREATE INDEX IF NOT EXISTS desktop_error_by_time ON desktop_error_event(occurred_at);
		CREATE TRIGGER IF NOT EXISTS desktop_error_prune_issue AFTER DELETE ON desktop_error_event
		WHEN NOT EXISTS (SELECT 1 FROM desktop_error_event WHERE issue_id = OLD.issue_id)
		BEGIN
			DELETE FROM desktop_error_issue WHERE id = OLD.issue_id;
		END;`)
	if err != nil {
		return err
	}
	return s.expire(ctx, time.Now())
}

// Expire on startup and access, including during periods without new reports.
func (s *Store) expire(ctx context.Context, now time.Time) error {
	_, err := s.db.ExecContext(ctx, deleteExpired, now.Add(-retention).UnixMilli())
	return err
}

func (s *Store) Record(ctx context.Context, data []byte, now time.Time) error {
	r, err := DecodeReport(data, now)
	if err != nil {
		return err
	}
	// Re-encode the validated public projection only. Never persist the request
	// bytes, headers, IP address or the random device identifier.
	detail, err := json.Marshal(r.Event)
	if err != nil {
		return err
	}
	device := sha256.Sum256([]byte(r.DeviceID))
	id := r.issueID()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, deleteExpired, now.Add(-retention).UnixMilli()); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `
		INSERT INTO desktop_error_issue(id, brand, module, action, code, error_type)
		VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO NOTHING`,
		id, r.Brand, r.Module, r.Action, r.Code, r.ErrorType); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `
		INSERT INTO desktop_error_event(event_id, issue_id, device_hash, occurred_at, version, platform, severity, detail)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(event_id) DO NOTHING`,
		r.EventID, id, device[:], r.OccurredAt, r.Version, r.Platform, r.Severity, string(detail))
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n == 0 {
		// A duplicate may claim a different issue. Roll back even that new issue.
		return err
	}
	// An offline client may deliver a previously unseen event after resolution.
	if _, err := tx.ExecContext(ctx, `
		UPDATE desktop_error_issue SET status = 'regressed', resolved_at = NULL
		WHERE id = ? AND status = 'resolved' AND resolved_at < ?`, id, r.OccurredAt); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM desktop_error_event WHERE rowid IN (
			SELECT rowid FROM desktop_error_event ORDER BY rowid
			LIMIT MAX(0, (SELECT count(*) FROM desktop_error_event) - ?)
		)`, maxEvents); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) SetStatus(ctx context.Context, id string, data []byte, now time.Time) (string, error) {
	if !idPattern.MatchString(id) {
		return "", ErrNotFound
	}
	status, err := DecodeStatus(data)
	if err != nil {
		return "", err
	}
	if err := s.expire(ctx, now); err != nil {
		return "", err
	}
	// Repeating the same PUT must not move the resolution boundary.
	res, err := s.db.ExecContext(ctx, `
		UPDATE desktop_error_issue SET status = ?,
			resolved_at = CASE WHEN ? = 'resolved' THEN coalesce(resolved_at, ?) END
		WHERE id = ?`, status, status, now.UnixMilli(), id)
	if err != nil {
		return "", err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return "", err
	}
	if n == 0 {
		return "", ErrNotFound
	}
	return status, nil
}
