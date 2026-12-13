package auth

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

var errPasswordConflict = errors.New("account or credential changed")

type passwordQuery interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

// EMAIL_ is indexed but not unique. Never select an arbitrary account or
// accept a different mailbox that MySQL's accent-insensitive collation matches.
func passwordAccount(ctx context.Context, db passwordQuery, email string, lock bool) (User, error) {
	query := userSelectList + `, COALESCE(c.PASSWORD_HASH_, '')
 FROM auth_user u LEFT JOIN auth_local_credential c ON c.USER_ID_=u.ID_
 WHERE u.EMAIL_=? LIMIT 2`
	if lock {
		query += " FOR UPDATE"
	}
	rows, err := db.QueryContext(ctx, query, email)
	if err != nil {
		return User{}, err
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return User{}, rows.Err()
		}
		return User{}, ErrNotFound
	}
	u, err := scanUserWithPassword(rows)
	if err != nil {
		return User{}, err
	}
	if rows.Next() || !u.Enabled || u.Role != "user" || normalizeEmail(u.Email) != email {
		return User{}, errPasswordConflict
	}
	return u, rows.Err()
}

func (s *MySQLStore) FindPasswordUser(ctx context.Context, email string) (User, error) {
	return passwordAccount(ctx, s.db, email, false)
}

// A zero ID is registration. For updates compare the previously checked
// credential under lock so concurrent requests cannot overwrite a newer one.
func (s *MySQLStore) SavePassword(ctx context.Context, expected User, hash string) (User, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, err
	}
	defer tx.Rollback()
	now := time.Now().UTC()
	email := normalizeEmail(expected.Email)
	u, err := passwordAccount(ctx, tx, email, true)
	if expected.ID == 0 && errors.Is(err, ErrNotFound) {
		u, err = upsertIdentityTx(ctx, tx, "email_code", email, email, email, "", now)
		if err == nil && (u.Role != "user" || !u.Enabled) {
			return User{}, errPasswordConflict
		}
	} else if err == nil && (expected.ID != u.ID || expected.PasswordHash != u.PasswordHash) {
		return User{}, errPasswordConflict
	}
	if err != nil {
		return User{}, err
	}
	if expected.PasswordHash == "" {
		_, err = tx.ExecContext(ctx, `INSERT INTO auth_local_credential (USER_ID_,PASSWORD_HASH_,PASSWORD_UPDATED_AT_,CREATED_AT_) VALUES (?,?,?,?)`, u.ID, hash, now, now)
	} else {
		_, err = tx.ExecContext(ctx, `UPDATE auth_local_credential SET PASSWORD_HASH_=?, PASSWORD_UPDATED_AT_=? WHERE USER_ID_=?`, hash, now, u.ID)
	}
	if err != nil {
		return User{}, err
	}
	if expected.ID != 0 {
		for _, query := range []string{
			"DELETE FROM auth_session WHERE USER_ID_=?",
			"DELETE FROM auth_desktop_sso_ticket WHERE USER_ID_=?",
			"DELETE FROM auth_desktop_grant WHERE USER_ID_=?",
		} {
			if _, err = tx.ExecContext(ctx, query, u.ID); err != nil {
				return User{}, err
			}
		}
	}
	u.PasswordHash = hash
	return u, tx.Commit()
}
