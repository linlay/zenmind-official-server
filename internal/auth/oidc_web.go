package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"time"
)

var oauthCodeValue = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
var pkceVerifierValue = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
var oidcSessionHash = regexp.MustCompile(`^[a-f0-9]{64}$`)

const webOIDCCodeSchema = `CREATE TABLE IF NOT EXISTS auth_oidc_web_code (
	CODE_HASH_ CHAR(64) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
	NONCE_ VARBINARY(255) NOT NULL,
	SCOPE_ VARCHAR(255) NOT NULL DEFAULT 'openid',
	SESSION_HASH_ CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
	EXPIRES_AT_ DATETIME(3) NOT NULL,
	INDEX IDX_OIDC_WEB_CODE_EXPIRY (EXPIRES_AT_)
) ENGINE=InnoDB`

type webOIDCGrant struct{ Session, Nonce, Scope string }

type webOIDCCodeStore interface {
	saveWebOIDCCode(context.Context, string, webOIDCGrant, time.Time, time.Time) error
	consumeWebOIDCCode(context.Context, string, time.Time) (webOIDCGrant, error)
}

func (s *MySQLStore) saveWebOIDCCode(ctx context.Context, code string, grant webOIDCGrant, now, expiry time.Time) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM auth_oidc_web_code WHERE EXPIRES_AT_ <= ?`, now); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO auth_oidc_web_code (CODE_HASH_, SESSION_HASH_, NONCE_, SCOPE_, EXPIRES_AT_) VALUES (?, ?, ?, ?, ?)`, code, grant.Session, grant.Nonce, grant.Scope, expiry)
	return err
}

func (s *MySQLStore) consumeWebOIDCCode(ctx context.Context, code string, now time.Time) (webOIDCGrant, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return webOIDCGrant{}, err
	}
	defer tx.Rollback()
	var grant webOIDCGrant
	err = tx.QueryRowContext(ctx, `SELECT SESSION_HASH_, NONCE_, SCOPE_ FROM auth_oidc_web_code WHERE CODE_HASH_ = ? AND EXPIRES_AT_ > ? FOR UPDATE`, code, now).Scan(&grant.Session, &grant.Nonce, &grant.Scope)
	if errors.Is(err, sql.ErrNoRows) {
		return webOIDCGrant{}, ErrNotFound
	}
	if err != nil {
		return webOIDCGrant{}, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM auth_oidc_web_code WHERE CODE_HASH_ = ?`, code); err != nil {
		return webOIDCGrant{}, err
	}
	return grant, tx.Commit()
}

func singleParam(values url.Values, key, expected string) bool {
	return len(values[key]) == 1 && values.Get(key) == expected
}

func (s *Server) oidcSessionStatus(w http.ResponseWriter, r *http.Request) {
	if !s.hasClientType("web") {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	token := bearerTokenFromRequest(r)
	authenticated := false
	for _, c := range s.oidcClients {
		if c.ClientType == "web" && c.acceptsCredential(token) {
			authenticated = true
			break
		}
	}
	if !authenticated {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Session status credential required.")
		return
	}
	var input struct {
		Subject string `json:"sub"`
		Session string `json:"sid"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	if json.NewDecoder(r.Body).Decode(&input) != nil || input.Subject == "" || !oidcSessionHash.MatchString(input.Session) {
		writeError(w, http.StatusBadRequest, "invalid_request", "Invalid session status request.")
		return
	}
	user, err := s.store.FindUserBySession(r.Context(), input.Session, s.now().UTC())
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrDisabledUser) {
		writeJSON(w, http.StatusOK, map[string]bool{"active": false})
		return
	}
	if err == nil {
		var subject string
		subject, err = s.jwtSubject(r.Context(), user.ID)
		if err == nil {
			writeJSON(w, http.StatusOK, map[string]bool{"active": subject == input.Subject})
			return
		}
	}
	writeError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "Session status is unavailable.")
}

func (s *Server) saveWebGrant(r *http.Request, client, hash, nonce, scope string, now time.Time) error {
	codes, ok := s.store.(webOIDCCodeStore)
	if !ok {
		return errors.New("web grant store unavailable")
	}
	cookie, err := s.sessionToken(r)
	if err != nil {
		return err
	}
	return codes.saveWebOIDCCode(r.Context(), hash, webOIDCGrant{Session: tokenHash(cookie), Nonce: nonce, Scope: scope}, now, now.Add(s.codeTTL(client)))
}

func (s *Server) prepareWebOIDCGrant(r *http.Request, client string, grants oidcGrantStore, hash string, now time.Time) error {
	codes, ok := s.store.(webOIDCCodeStore)
	if !ok {
		return errors.New("web OIDC code store unavailable")
	}
	ctx := r.Context()
	code, err := codes.consumeWebOIDCCode(ctx, hash, now)
	if err != nil {
		return err
	}
	user, err := s.store.FindUserBySession(ctx, code.Session, now)
	if err != nil {
		return err
	}
	sub, err := s.jwtSubject(ctx, user.ID)
	if err != nil {
		return err
	}
	return grants.createOIDCGrant(ctx, hash, oidcGrant{UserID: user.ID, Subject: sub, Nonce: code.Nonce, Scope: code.Scope, SessionHash: code.Session}, now, now.Add(s.codeTTL(client)))
}
