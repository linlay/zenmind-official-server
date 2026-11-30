package auth

import (
	"context"
	"database/sql"
	"encoding/csv"
	"errors"
	"io"
	"strconv"

	mysqlDriver "github.com/go-sql-driver/mysql"
	"github.com/google/uuid"
)

func validPublicSubject(subject string) bool {
	id, err := uuid.Parse(subject)
	return err == nil && id.Version() == 4 && id.Variant() == uuid.RFC4122 && id.String() == subject
}

func legacyJWTSubject(userID int64) string {
	return "user:" + strconv.FormatInt(userID, 10)
}

func (s *Server) jwtSubject(ctx context.Context, userID int64) (string, error) {
	if s.desktopJWTSigner.usePublicSubject {
		return s.store.PublicSubjectForUser(ctx, userID)
	}
	return legacyJWTSubject(userID), nil
}

func (s *MySQLStore) FindUserByPublicSubject(ctx context.Context, subject string) (User, error) {
	user, err := scanUserWithPassword(s.db.QueryRowContext(
		ctx,
		userSelectList+`, '' AS PASSWORD_HASH_
		 FROM auth_user_subject subject
		 INNER JOIN auth_user u ON u.ID_ = subject.USER_ID_
		 WHERE subject.SUBJECT_ = ?`,
		subject,
	))
	if err == nil && !user.Enabled {
		err = ErrDisabledUser
	}
	return user, err
}

func (s *MySQLStore) PublicSubjectForUser(ctx context.Context, userID int64) (string, error) {
	for attempt := 0; attempt < 3; attempt++ {
		var subject string
		err := s.db.QueryRowContext(ctx, `SELECT SUBJECT_ FROM auth_user_subject WHERE USER_ID_ = ?`, userID).Scan(&subject)
		if !errors.Is(err, sql.ErrNoRows) {
			return subject, err
		}
		id, err := uuid.NewRandom()
		if err != nil {
			return "", err
		}
		subject = id.String()
		_, err = s.db.ExecContext(ctx, `INSERT INTO auth_user_subject (USER_ID_, SUBJECT_) VALUES (?, ?)`, userID, subject)
		if err == nil {
			return subject, nil
		}
		// A concurrent request may have already assigned this account a UUID.
		var mysqlErr *mysqlDriver.MySQLError
		if !errors.As(err, &mysqlErr) || mysqlErr.Number != 1062 {
			return "", err
		}
	}
	return "", errors.New("unable to allocate a unique public subject for an account")
}

// ExportPublicSubjects assigns missing UUIDs and writes the alias list for consumers.
func (s *MySQLStore) ExportPublicSubjects(ctx context.Context, output io.Writer) error {
	writer := csv.NewWriter(output)
	if err := writer.Write([]string{"public_sub", "legacy_sub"}); err != nil {
		return err
	}
	var lastID int64
	for {
		ids, err := s.userIDsAfter(ctx, lastID)
		if err != nil {
			return err
		}
		if len(ids) == 0 {
			writer.Flush()
			return writer.Error()
		}
		for _, userID := range ids {
			subject, err := s.PublicSubjectForUser(ctx, userID)
			if err != nil {
				return err
			}
			if err := writer.Write([]string{subject, legacyJWTSubject(userID)}); err != nil {
				return err
			}
		}
		lastID = ids[len(ids)-1]
	}
}

func (s *MySQLStore) userIDsAfter(ctx context.Context, lastID int64) ([]int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT ID_ FROM auth_user WHERE ID_ > ? ORDER BY ID_ LIMIT 250`, lastID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
