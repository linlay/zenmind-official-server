package auth

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

var errPasswordConflict = errors.New("account or credential changed")

type accountLookup int

const (
	readPassword accountLookup = iota
	writePassword
	linkIdentity
)

type passwordQuery interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

// EMAIL_ is indexed but not unique. Never select an arbitrary account or
// accept a different mailbox that MySQL's accent-insensitive collation matches.
func passwordAccount(ctx context.Context, db passwordQuery, email string, mode accountLookup) (User, error) {
	query := userSelectList + `, COALESCE(c.PASSWORD_HASH_, '')
 FROM auth_user u LEFT JOIN auth_local_credential c ON c.USER_ID_=u.ID_
 WHERE u.EMAIL_=? LIMIT 3`
	if mode != readPassword {
		query += " FOR UPDATE"
	}
	rows, err := db.QueryContext(ctx, query, email)
	if err != nil {
		return User{}, err
	}
	defer rows.Close()
	var matches []User
	for rows.Next() {
		u, err := scanUserWithPassword(rows)
		if err != nil {
			return User{}, err
		}
		if !u.Enabled || u.Role != "user" || normalizeEmail(u.Email) != email || len(matches) == 2 {
			return User{}, errPasswordConflict
		}
		matches = append(matches, u)
	}
	if err := rows.Err(); err != nil {
		return User{}, err
	}
	switch len(matches) {
	case 0:
		return User{}, ErrNotFound
	case 1:
		return matches[0], nil
	}

	// An existing verified mailbox can disambiguate a password operation.
	// Never use this exception to link a new identity to a duplicate email.
	if mode == linkIdentity {
		return User{}, errPasswordConflict
	}
	owner, legacy := matches[0], matches[1]
	if owner.AuthProvider == "authentik" {
		owner, legacy = legacy, owner
	}
	if legacy.AuthProvider != "authentik" || (owner.AuthProvider != "google" && owner.AuthProvider != "email_code") {
		return User{}, errPasswordConflict
	}
	query = `SELECT SUBJECT_, EMAIL_ FROM auth_identity
        WHERE USER_ID_=? AND PROVIDER_='email_code' AND SUBJECT_=? AND EMAIL_VERIFIED_=1
        AND NOT EXISTS (SELECT 1 FROM auth_identity WHERE USER_ID_=?)
        AND NOT EXISTS (SELECT 1 FROM auth_local_credential WHERE USER_ID_=?)`
	if mode == writePassword {
		query += " FOR UPDATE"
	}
	var subject, mailbox string
	err = db.QueryRowContext(ctx, query, owner.ID, email, legacy.ID, legacy.ID).Scan(&subject, &mailbox)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, errPasswordConflict
	}
	if err != nil {
		return User{}, err
	}
	if subject != email || normalizeEmail(mailbox) != email {
		return User{}, errPasswordConflict
	}
	return owner, nil
}

func (s *MySQLStore) FindPasswordUser(ctx context.Context, email string) (User, error) {
	return passwordAccount(ctx, s.db, email, readPassword)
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
	u, err := passwordAccount(ctx, tx, email, writePassword)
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
