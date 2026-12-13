package auth

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
)

// Compatibility mode uses existing grants, including revocation tombstones.
// Never create an empty authorization table when the configured database is wrong.
func (s *MySQLStore) CheckOfflineGrantSchema(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, "SELECT GRANT_ID_, BOT_ID_, USER_ID_, SUBJECT_, REFRESH_HASH_, CREATED_AT_ FROM auth_bot_model_grant LIMIT 0")
	if err != nil {
		return err
	}
	return rows.Close()
}

var errOfflineExpired = errors.New("offline grant expired")

type offlineGrantStore interface {
	enrollOfflineGrant(context.Context, offlineGrantKey, int64, string) error
	checkOfflineGrant(context.Context, offlineGrantKey, string, string) error
	revokeOfflineGrant(context.Context, offlineGrantKey) error
}

// Older rows contain a client-side resource UUID in a non-null column.
// New rows use a policy fingerprint in that column. Legacy callers still match their binding.
func (k offlineGrantKey) storageBinding() string {
	if k.legacyBinding != "" {
		return k.legacyBinding
	}
	return k.policyBinding
}

func (s *MySQLStore) enrollOfflineGrant(ctx context.Context, k offlineGrantKey, userID int64, hash string) error {
	// An idempotent retry may only reuse the very same subject and initial secret.
	_, err := s.db.ExecContext(ctx, `INSERT INTO auth_bot_model_grant
		(GRANT_ID_, BOT_ID_, USER_ID_, SUBJECT_, REFRESH_HASH_) VALUES (?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE GRANT_ID_ = GRANT_ID_`, k.GrantID, k.storageBinding(), userID, k.Subject, hash)
	if err != nil {
		return err
	}
	return s.checkOfflineGrant(ctx, k, hash, hash)
}

func (s *MySQLStore) checkOfflineGrant(ctx context.Context, k offlineGrantKey, current, next string) error {
	const lookup = `SELECT g.REFRESH_HASH_, TIMESTAMPDIFF(MICROSECOND,g.CREATED_AT_,CURRENT_TIMESTAMP(3)) FROM auth_bot_model_grant g JOIN auth_user u ON g.USER_ID_ = u.ID_
		WHERE g.GRANT_ID_ = ? AND (g.BOT_ID_ = ? OR (? AND LEFT(g.BOT_ID_,2) <> 'p:')) AND g.SUBJECT_ = ? AND g.REFRESH_HASH_ IS NOT NULL AND u.ENABLED_ = 1`
	var elapsed int64
	args := []any{k.GrantID, k.storageBinding(), k.allowLegacy, k.Subject}
	var stored string
	if current == "" {
		err := s.db.QueryRowContext(ctx, lookup, args...).Scan(&stored, &elapsed)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err == nil && k.maxAge > 0 && elapsed >= k.maxAge.Microseconds() {
			return errOfflineExpired
		}
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	err = tx.QueryRowContext(ctx, lookup+" FOR UPDATE", args...).Scan(&stored, &elapsed)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	// A duplicate rotation is valid only with the same successor.
	if stored != next && subtle.ConstantTimeCompare([]byte(stored), []byte(current)) != 1 {
		return ErrNotFound
	}
	if k.maxAge > 0 && elapsed >= k.maxAge.Microseconds() {
		return errOfflineExpired
	}
	if stored != next {
		if _, err := tx.ExecContext(ctx, `UPDATE auth_bot_model_grant SET REFRESH_HASH_ = ? WHERE GRANT_ID_ = ?`, next, k.GrantID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *MySQLStore) revokeOfflineGrant(ctx context.Context, k offlineGrantKey) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO auth_bot_model_grant (GRANT_ID_, BOT_ID_) VALUES (?, ?)
		ON DUPLICATE KEY UPDATE REFRESH_HASH_ = IF(? = '' OR BOT_ID_ = ?, NULL, REFRESH_HASH_)`, k.GrantID, k.storageBinding(), k.legacyBinding, k.legacyBinding)
	return err
}
