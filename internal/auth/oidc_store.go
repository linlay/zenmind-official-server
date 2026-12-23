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
	SESSION_HASH_ CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
	EXPIRES_AT_ DATETIME(3) NOT NULL,
	INDEX IDX_DESKTOP_GRANT_EXPIRY (EXPIRES_AT_)
) ENGINE=InnoDB`
const desktopRefreshSchema = `CREATE TABLE IF NOT EXISTS auth_desktop_refresh (
	TOKEN_HASH_ CHAR(64) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
	GRANT_HASH_ CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
	FOREIGN KEY (GRANT_HASH_) REFERENCES auth_desktop_grant(GRANT_HASH_) ON DELETE CASCADE
) ENGINE=InnoDB`

type oidcGrant struct {
	UserID                                          int64
	Subject, Nonce, Scope, SessionHash, DisplayName string
}

type oidcGrantStore interface {
	createOIDCGrant(context.Context, string, oidcGrant, time.Time, time.Time) error
	rotateOIDCGrant(ctx context.Context, hash string, refresh, web bool, next string, now, expires time.Time, issue func(oidcGrant, string) error) error
	revokeOIDCRefresh(context.Context, string) error
}

func (s *MySQLStore) createOIDCGrant(ctx context.Context, hash string, grant oidcGrant, now, expires time.Time) error {
	if _, err := s.db.ExecContext(ctx, "DELETE FROM auth_desktop_grant WHERE EXPIRES_AT_ <= ? LIMIT 128", now); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, "INSERT INTO auth_desktop_grant (GRANT_HASH_, USER_ID_, SUBJECT_, NONCE_, SCOPE_, SESSION_HASH_, EXPIRES_AT_) VALUES (?,?,?,?,?,?,?)", hash, grant.UserID, grant.Subject, grant.Nonce, grant.Scope, grant.SessionHash, expires)
	return err
}

func (s *MySQLStore) rotateOIDCGrant(ctx context.Context, hash string, refresh, web bool, next string, now, expires time.Time, issue func(oidcGrant, string) error) error {
	var grant oidcGrant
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
	err = tx.QueryRowContext(ctx, `SELECT g.USER_ID_, g.SUBJECT_, g.NONCE_, g.SCOPE_, g.SESSION_HASH_, g.CURRENT_REFRESH_, u.ROLE_, u.ENABLED_, u.DISPLAY_NAME_
		FROM auth_desktop_grant g JOIN auth_user u ON u.ID_ = g.USER_ID_
		WHERE g.GRANT_HASH_ = ? AND g.EXPIRES_AT_ > ? FOR UPDATE`, key, now).Scan(&grant.UserID, &grant.Subject, &grant.Nonce, &grant.Scope, &grant.SessionHash, &current, &role, &enabled, &grant.DisplayName)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if web != (grant.SessionHash != "") {
		return ErrNotFound
	}
	sessionActive := true
	if web {
		// Hold the website session row through rotation so logout and refresh serialize.
		var active int
		err := tx.QueryRowContext(ctx, `SELECT 1 FROM auth_session WHERE TOKEN_HASH_ = ? AND USER_ID_ = ? AND EXPIRES_AT_ > ? FOR UPDATE`, grant.SessionHash, grant.UserID, now).Scan(&active)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		sessionActive = err == nil
	}
	if !enabled || !sessionActive || (!refresh && current != "") || (refresh && current != hash) {
		// A disabled account, ended web session or replay invalidates the entire family.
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

func (s *MySQLStore) revokeOIDCRefresh(ctx context.Context, hash string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM auth_desktop_grant WHERE GRANT_HASH_ = (SELECT GRANT_HASH_ FROM auth_desktop_refresh WHERE TOKEN_HASH_ = ?)", hash)
	return err
}
