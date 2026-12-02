package auth

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

var oauthCodeValue = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
var pkceVerifierValue = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
var oidcSessionHash = regexp.MustCompile(`^[a-f0-9]{64}$`)

const webOIDCCodeSchema = `CREATE TABLE IF NOT EXISTS auth_oidc_web_code (
	CODE_HASH_ CHAR(64) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
	NONCE_ VARBINARY(255) NOT NULL,
	SESSION_HASH_ CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
	EXPIRES_AT_ DATETIME(3) NOT NULL,
	INDEX IDX_OIDC_WEB_CODE_EXPIRY (EXPIRES_AT_)
) ENGINE=InnoDB`

type WebOIDCClient struct {
	ClientID, RedirectURL, StatusToken, ModelGrantToken string
}

func WebOIDCClientFromEnv(desktopClientID string) (*WebOIDCClient, error) {
	clientID := os.Getenv("WEB_OIDC_CLIENT_ID")
	redirectURL := os.Getenv("WEB_OIDC_REDIRECT_URI")
	tokenFile := os.Getenv("OIDC_SESSION_STATUS_TOKEN_FILE")
	if clientID == "" && redirectURL == "" && tokenFile == "" {
		// Accept the earlier deployment settings as a complete registration.
		clientID = os.Getenv("SSO_GATEWAY_CLIENT_ID")
		redirectURL = os.Getenv("SSO_GATEWAY_REDIRECT_URL")
		tokenFile = os.Getenv("SSO_GATEWAY_STATUS_TOKEN_FILE")
	}
	return LoadWebOIDCClient(clientID, redirectURL, tokenFile, os.Getenv("OIDC_MODEL_GRANT_TOKEN_FILE"), desktopClientID)
}

func LoadWebOIDCClient(clientID, redirectURL, tokenFile, modelGrantFile, desktopClientID string) (*WebOIDCClient, error) {
	if clientID == "" && redirectURL == "" && tokenFile == "" && modelGrantFile == "" {
		return nil, nil
	}
	u, err := url.Parse(redirectURL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		(u.Scheme != "https" && (u.Scheme != "http" || !net.ParseIP(u.Hostname()).IsLoopback())) ||
		u.Path == "" || clientID == desktopClientID || strings.TrimSpace(clientID) != clientID || clientID == "" || len(clientID) > 256 || tokenFile == "" {
		return nil, errors.New("web OIDC client requires a client ID, exact HTTPS or loopback callback, and a status token file")
	}
	status, err := readOIDCServiceToken(tokenFile)
	if err != nil {
		return nil, fmt.Errorf("session status credential: %w", err)
	}
	client := &WebOIDCClient{ClientID: clientID, RedirectURL: redirectURL, StatusToken: status}
	if modelGrantFile != "" {
		client.ModelGrantToken, err = readOIDCServiceToken(modelGrantFile)
		if err != nil {
			return nil, fmt.Errorf("model grant credential: %w", err)
		}
		if client.ModelGrantToken == status {
			return nil, errors.New("model grant and session status credentials must be distinct")
		}
	}
	return client, nil
}

func readOIDCServiceToken(tokenFile string) (string, error) {
	raw, err := os.ReadFile(tokenFile)
	if err != nil {
		return "", err
	}
	for len(raw) > 0 && (raw[len(raw)-1] == '\n' || raw[len(raw)-1] == '\r') {
		raw = raw[:len(raw)-1]
	}
	if len(raw) < 32 || len(raw) > 4096 {
		return "", errors.New("service credential must contain 32 to 4096 visible ASCII characters")
	}
	for _, b := range raw {
		if b < 33 || b > 126 {
			return "", errors.New("service credential must contain 32 to 4096 visible ASCII characters")
		}
	}
	return string(raw), nil
}

type webOIDCGrant struct{ Session, Nonce string }

type webOIDCCodeStore interface {
	saveWebOIDCCode(context.Context, string, webOIDCGrant, time.Time, time.Time) error
	consumeWebOIDCCode(context.Context, string, time.Time) (webOIDCGrant, error)
}

func (s *MySQLStore) saveWebOIDCCode(ctx context.Context, code string, grant webOIDCGrant, now, expiry time.Time) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM auth_oidc_web_code WHERE EXPIRES_AT_ <= ?`, now); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO auth_oidc_web_code (CODE_HASH_, SESSION_HASH_, NONCE_, EXPIRES_AT_) VALUES (?, ?, ?, ?)`, code, grant.Session, grant.Nonce, expiry)
	return err
}

func (s *MySQLStore) consumeWebOIDCCode(ctx context.Context, code string, now time.Time) (webOIDCGrant, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return webOIDCGrant{}, err
	}
	defer tx.Rollback()
	var grant webOIDCGrant
	err = tx.QueryRowContext(ctx, `SELECT SESSION_HASH_, NONCE_ FROM auth_oidc_web_code WHERE CODE_HASH_ = ? AND EXPIRES_AT_ > ? FOR UPDATE`, code, now).Scan(&grant.Session, &grant.Nonce)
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
	cfg := s.webOIDCClient
	if cfg == nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if subtle.ConstantTimeCompare([]byte(bearerTokenFromRequest(r)), []byte(cfg.StatusToken)) != 1 {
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

func (s *Server) saveWebGrant(r *http.Request, hash, nonce string, now time.Time) error {
	codes, ok := s.store.(webOIDCCodeStore)
	if !ok {
		return errors.New("web grant store unavailable")
	}
	cookie, err := s.sessionToken(r)
	if err != nil {
		return err
	}
	return codes.saveWebOIDCCode(r.Context(), hash, webOIDCGrant{Session: tokenHash(cookie), Nonce: nonce}, now, now.Add(s.desktopTicketTTL))
}

func (s *Server) redeemWebOIDCCode(w http.ResponseWriter, r *http.Request, hash string) {
	codes, ok := s.store.(webOIDCCodeStore)
	if !ok {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	now := s.now().UTC()
	grant, err := codes.consumeWebOIDCCode(r.Context(), hash, now)
	var user User
	if err == nil {
		user, err = s.store.FindUserBySession(r.Context(), grant.Session, now)
	}
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrDisabledUser) {
		oauthError(w, 400, "invalid_grant")
		return
	}
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	sub, err := s.jwtSubject(r.Context(), user.ID)
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	id, err := s.signIDToken(s.webOIDCClient.ClientID, sub, grant.Nonce, grant.Session, now)
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	const ttl = 5 * time.Minute
	signer := s.desktopJWTSigner
	access, err := signer.issueWithPolicy(identityClaims{}, sub, now, []string{signer.issuer + "/api/userinfo"}, "openid", ttl)
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	writeJSON(w, 200, map[string]any{"id_token": id, "access_token": access.Token, "token_type": "Bearer", "expires_in": int(ttl.Seconds()), "scope": "openid"})
}
