package auth

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/google/uuid"
)

// Each ID names one explicit consent. A NULL hash is a revocation tombstone:
// a late first-grant request cannot recreate a grant after its Bot was deleted.
const botOfflineSchema = `CREATE TABLE IF NOT EXISTS auth_bot_model_grant (
	GRANT_ID_ CHAR(36) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
	BOT_ID_ CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
	USER_ID_ BIGINT UNSIGNED NULL,
	SUBJECT_ VARBINARY(255) NULL,
	REFRESH_HASH_ CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
	CREATED_AT_ DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
	FOREIGN KEY (USER_ID_) REFERENCES auth_user(ID_) ON DELETE CASCADE
) ENGINE=InnoDB`

type botOfflineStore interface {
	enrollBotGrant(context.Context, botGrantKey, int64, string) error
	checkBotGrant(context.Context, botGrantKey, string, string) error
	revokeBotGrant(context.Context, botGrantKey) error
}

type botGrantKey struct {
	GrantID string `json:"grant_id"`
	BotID   string `json:"bot_id"`
	Subject string `json:"sub"`
}

func canonicalBotUUID(raw string) bool {
	id, err := uuid.Parse(raw)
	return err == nil && id != uuid.Nil && id.String() == raw
}

func (s *MySQLStore) enrollBotGrant(ctx context.Context, k botGrantKey, userID int64, hash string) error {
	// An idempotent retry may only reuse the very same owner, Bot and initial secret.
	_, err := s.db.ExecContext(ctx, `INSERT INTO auth_bot_model_grant
		(GRANT_ID_, BOT_ID_, USER_ID_, SUBJECT_, REFRESH_HASH_) VALUES (?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE GRANT_ID_ = GRANT_ID_`, k.GrantID, k.BotID, userID, k.Subject, hash)
	if err != nil {
		return err
	}
	return s.checkBotGrant(ctx, k, hash, hash)
}

func (s *MySQLStore) checkBotGrant(ctx context.Context, k botGrantKey, current, next string) error {
	const lookup = `SELECT g.REFRESH_HASH_ FROM auth_bot_model_grant g JOIN auth_user u ON g.USER_ID_ = u.ID_
		WHERE g.GRANT_ID_ = ? AND g.BOT_ID_ = ? AND g.SUBJECT_ = ? AND g.REFRESH_HASH_ IS NOT NULL AND u.ENABLED_ = 1`
	var stored string
	if current == "" {
		err := s.db.QueryRowContext(ctx, lookup, k.GrantID, k.BotID, k.Subject).Scan(&stored)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	err = tx.QueryRowContext(ctx, lookup+" FOR UPDATE", k.GrantID, k.BotID, k.Subject).Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	// Both preimages come from the authenticated Gateway. Once rotated, only
	// possession of the actual successor authorizes recovery of a lost response.
	if stored != next {
		if subtle.ConstantTimeCompare([]byte(stored), []byte(current)) != 1 {
			return ErrNotFound
		}
		if _, err := tx.ExecContext(ctx, `UPDATE auth_bot_model_grant SET REFRESH_HASH_ = ? WHERE GRANT_ID_ = ?`, next, k.GrantID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *MySQLStore) revokeBotGrant(ctx context.Context, k botGrantKey) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO auth_bot_model_grant (GRANT_ID_, BOT_ID_) VALUES (?, ?)
		ON DUPLICATE KEY UPDATE REFRESH_HASH_ = IF(BOT_ID_ = ?, NULL, REFRESH_HASH_)`, k.GrantID, k.BotID, k.BotID)
	return err
}

func (s *Server) authenticateBotGateway(w http.ResponseWriter, r *http.Request) bool {
	w.Header().Set("Cache-Control", "no-store")
	c := s.webOIDCClient
	if c == nil || c.ModelGrantToken == "" {
		http.NotFound(w, r)
		return false
	}
	if subtle.ConstantTimeCompare([]byte(bearerTokenFromRequest(r)), []byte(c.ModelGrantToken)) != 1 {
		oauthError(w, http.StatusUnauthorized, "invalid_client")
		return false
	}
	return true
}

func botGrantError(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrDisabledUser) {
		oauthError(w, http.StatusForbidden, "invalid_grant")
	} else {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
	}
}

func (s *Server) botOffline(w http.ResponseWriter, r *http.Request) {
	if !s.authenticateBotGateway(w, r) {
		return
	}
	var in struct {
		botGrantKey
		Current string `json:"refresh_token"`
		Next    string `json:"next_refresh_token"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
	dec.DisallowUnknownFields()
	if dec.Decode(&in) != nil || dec.Decode(new(any)) != io.EOF || !canonicalBotUUID(in.BotID) || !canonicalBotUUID(in.GrantID) {
		oauthError(w, 400, "invalid_request")
		return
	}
	store, ok := s.store.(botOfflineStore)
	if !ok {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	switch r.PathValue("action") {
	case "revoke":
		if err := store.revokeBotGrant(r.Context(), in.botGrantKey); err != nil {
			botGrantError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case "status":
		if err := store.checkBotGrant(r.Context(), in.botGrantKey, "", ""); err != nil {
			botGrantError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case "refresh":
		if !oauthCodeValue.MatchString(in.Current) || !oauthCodeValue.MatchString(in.Next) || in.Current == in.Next {
			oauthError(w, 400, "invalid_request")
			return
		}
		if err := store.checkBotGrant(r.Context(), in.botGrantKey, tokenHash(in.Current), tokenHash(in.Next)); err != nil {
			botGrantError(w, err)
			return
		}
		s.issueBotAccess(w, in.BotID, in.Subject, s.now().UTC())
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) issueBotAccess(w http.ResponseWriter, bot, owner string, now time.Time) {
	const ttl = 5 * time.Minute
	access, err := s.desktopJWTSigner.issueWithPolicy(identityClaims{BotID: bot}, owner, now, []string{"zenmind-services"}, "models:invoke", ttl)
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"access_token": access.Token, "token_type": "Bearer", "scope": access.Scope, "expires_in": int(ttl / time.Second)})
}
