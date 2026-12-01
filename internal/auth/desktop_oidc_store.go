package auth

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// The grant row is the serialization point for redemption, rotation and revocation.
// Spent refresh hashes remain associated with the grant until expiry to detect reuse.
const desktopGrantSchema = `CREATE TABLE IF NOT EXISTS auth_desktop_grant (
	GRANT_HASH_ CHAR(64) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
	USER_ID_ BIGINT UNSIGNED NOT NULL,
	SUBJECT_ VARCHAR(255) NOT NULL,
	NONCE_ VARCHAR(255) NOT NULL,
	SCOPE_ VARCHAR(64) NOT NULL,
	CURRENT_REFRESH_ CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
	EXPIRES_AT_ DATETIME(3) NOT NULL,
	INDEX IDX_DESKTOP_GRANT_EXPIRY (EXPIRES_AT_)
) ENGINE=InnoDB`
const desktopRefreshSchema = `CREATE TABLE IF NOT EXISTS auth_desktop_refresh (
	TOKEN_HASH_ CHAR(64) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
	GRANT_HASH_ CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
	FOREIGN KEY (GRANT_HASH_) REFERENCES auth_desktop_grant(GRANT_HASH_) ON DELETE CASCADE
) ENGINE=InnoDB`

type desktopGrant struct {
	UserID                int64
	Subject, Nonce, Scope string
}

type desktopGrantStore interface {
	createDesktopGrant(context.Context, string, desktopGrant, time.Time, time.Time) error
	rotateDesktopGrant(context.Context, string, bool, string, time.Time, time.Time, func(desktopGrant, string) error) error
	revokeDesktopRefresh(context.Context, string) error
}

func (s *MySQLStore) createDesktopGrant(ctx context.Context, hash string, grant desktopGrant, now, expires time.Time) error {
	if _, err := s.db.ExecContext(ctx, "DELETE FROM auth_desktop_grant WHERE EXPIRES_AT_ <= ? LIMIT 128", now); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, "INSERT INTO auth_desktop_grant (GRANT_HASH_, USER_ID_, SUBJECT_, NONCE_, SCOPE_, EXPIRES_AT_) VALUES (?,?,?,?,?,?)", hash, grant.UserID, grant.Subject, grant.Nonce, grant.Scope, expires)
	return err
}

func (s *MySQLStore) rotateDesktopGrant(ctx context.Context, hash string, refresh bool, next string, now, expires time.Time, issue func(desktopGrant, string) error) error {
	var grant desktopGrant
	key := hash
	if refresh {
		err := s.db.QueryRowContext(ctx, "SELECT GRANT_HASH_ FROM auth_desktop_refresh WHERE TOKEN_HASH_ = ?", hash).Scan(&key)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var current, role string
	var enabled bool
	err = tx.QueryRowContext(ctx, "SELECT g.USER_ID_, g.SUBJECT_, g.NONCE_, g.SCOPE_, g.CURRENT_REFRESH_, u.ROLE_, u.ENABLED_ FROM auth_desktop_grant g JOIN auth_user u ON u.ID_ = g.USER_ID_ WHERE g.GRANT_HASH_ = ? AND g.EXPIRES_AT_ > ? FOR UPDATE", key, now).Scan(&grant.UserID, &grant.Subject, &grant.Nonce, &grant.Scope, &current, &role, &enabled)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if !enabled || (!refresh && current != "") || (refresh && current != hash) {
		// A disabled account or replay invalidates the entire family.
		if _, err = tx.ExecContext(ctx, "DELETE FROM auth_desktop_grant WHERE GRANT_HASH_ = ?", key); err != nil {
			return err
		}
		if err = tx.Commit(); err != nil {
			return err
		}
		return ErrNotFound
	}
	if err := issue(grant, role); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO auth_desktop_refresh (TOKEN_HASH_,GRANT_HASH_) VALUES (?,?)", next, key); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE auth_desktop_grant SET CURRENT_REFRESH_ = ?, EXPIRES_AT_ = ? WHERE GRANT_HASH_ = ?", next, expires, key); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *MySQLStore) revokeDesktopRefresh(ctx context.Context, hash string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM auth_desktop_grant WHERE GRANT_HASH_ = (SELECT GRANT_HASH_ FROM auth_desktop_refresh WHERE TOKEN_HASH_ = ?)", hash)
	return err
}
