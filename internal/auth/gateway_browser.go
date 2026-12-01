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
	"time"
)

const gatewayBrowserScope = "gateway:login"
const gatewayCodeTTL = time.Minute

var gatewayOAuthValue = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
var gatewayPKCEVerifier = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
var gatewaySessionHash = regexp.MustCompile(`^[a-f0-9]{64}$`)

const gatewayBrowserSchema = `CREATE TABLE IF NOT EXISTS auth_gateway_code (
	CODE_HASH_ CHAR(64) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
	SESSION_HASH_ CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
	EXPIRES_AT_ DATETIME(3) NOT NULL,
	INDEX IDX_AUTH_GATEWAY_CODE_EXPIRY (EXPIRES_AT_)
) ENGINE=InnoDB`

type GatewayBrowserConfig struct {
	ClientID, RedirectURL, StatusToken string
}

func GatewayBrowserFromEnv() (*GatewayBrowserConfig, error) {
	clientID := os.Getenv("SSO_GATEWAY_CLIENT_ID")
	redirectURL := os.Getenv("SSO_GATEWAY_REDIRECT_URL")
	tokenFile := os.Getenv("SSO_GATEWAY_STATUS_TOKEN_FILE")
	if clientID == "" && redirectURL == "" && tokenFile == "" {
		return nil, nil
	}
	u, err := url.Parse(redirectURL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		(u.Scheme != "https" && (u.Scheme != "http" || !net.ParseIP(u.Hostname()).IsLoopback())) ||
		u.Path != "/auth/zenmind/callback" || clientID == "" || len(clientID) > 256 || tokenFile == "" {
		return nil, errors.New("gateway browser requires a client ID, exact HTTPS or loopback callback, and a status token file")
	}
	raw, err := os.ReadFile(tokenFile)
	if err != nil {
		return nil, fmt.Errorf("read gateway status token: %w", err)
	}
	for len(raw) > 0 && (raw[len(raw)-1] == '\n' || raw[len(raw)-1] == '\r') {
		raw = raw[:len(raw)-1]
	}
	if len(raw) < 32 || len(raw) > 4096 {
		return nil, errors.New("gateway status token must contain 32 to 4096 visible ASCII characters")
	}
	for _, b := range raw {
		if b < 33 || b > 126 {
			return nil, errors.New("gateway status token must contain 32 to 4096 visible ASCII characters")
		}
	}
	return &GatewayBrowserConfig{ClientID: clientID, RedirectURL: redirectURL, StatusToken: string(raw)}, nil
}

type gatewayCodeStore interface {
	saveGatewayCode(context.Context, string, string, time.Time, time.Time) error
	consumeGatewayCode(context.Context, string, time.Time) (string, error)
}

func (s *MySQLStore) saveGatewayCode(ctx context.Context, code, session string, now, expiry time.Time) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM auth_gateway_code WHERE EXPIRES_AT_ <= ?`, now); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO auth_gateway_code (CODE_HASH_, SESSION_HASH_, EXPIRES_AT_) VALUES (?, ?, ?)`, code, session, expiry)
	return err
}

func (s *MySQLStore) consumeGatewayCode(ctx context.Context, code string, now time.Time) (string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var session string
	err = tx.QueryRowContext(ctx, `SELECT SESSION_HASH_ FROM auth_gateway_code WHERE CODE_HASH_ = ? AND EXPIRES_AT_ > ? FOR UPDATE`, code, now).Scan(&session)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM auth_gateway_code WHERE CODE_HASH_ = ?`, code); err != nil {
		return "", err
	}
	return session, tx.Commit()
}

func (s *Server) gatewayAuthorize(w http.ResponseWriter, r *http.Request) {
	cfg := s.gatewayBrowser
	if cfg == nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q) != 6 || !gatewayParam(q, "client_id", cfg.ClientID) ||
		!gatewayParam(q, "redirect_uri", cfg.RedirectURL) || !gatewayParam(q, "response_type", "code") ||
		!gatewayParam(q, "code_challenge_method", "S256") || len(q["state"]) != 1 || !gatewayOAuthValue.MatchString(q.Get("state")) ||
		len(q["code_challenge"]) != 1 || !gatewayOAuthValue.MatchString(q.Get("code_challenge")) {
		writeError(w, http.StatusBadRequest, "invalid_gateway_request", "Invalid Gateway authorization request.")
		return
	}
	now := s.now().UTC()
	if !s.rateLimiter.allow("gateway-authorize:"+s.requestIP(r), 30, time.Minute, now) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "Try again later.")
		return
	}
	token, err := s.sessionToken(r)
	var session string
	if err == nil {
		session = tokenHash(token)
		_, err = s.store.FindUserBySession(r.Context(), session, now)
	}
	if errors.Is(err, ErrNotFound) {
		login, _ := url.Parse(s.authLoginURL)
		params := login.Query()
		params.Set("return_to", r.URL.RequestURI())
		login.RawQuery = params.Encode()
		http.Redirect(w, r, login.String(), http.StatusSeeOther)
		return
	}
	if errors.Is(err, ErrDisabledUser) {
		writeError(w, http.StatusForbidden, "account_disabled", "This account is disabled.")
		return
	}
	codes, supported := s.store.(gatewayCodeStore)
	if err != nil || !supported || !s.desktopJWTSigner.configured() {
		writeError(w, http.StatusServiceUnavailable, "gateway_login_unavailable", "Gateway login is unavailable.")
		return
	}
	code, err := randomToken()
	if err == nil {
		err = codes.saveGatewayCode(r.Context(), tokenHash(code+"."+q.Get("code_challenge")), session, now, now.Add(gatewayCodeTTL))
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "gateway_login_unavailable", "Gateway login is unavailable.")
		return
	}
	callback, _ := url.Parse(cfg.RedirectURL)
	params := url.Values{"state": {q.Get("state")}, "code": {code}}
	callback.RawQuery = params.Encode()
	http.Redirect(w, r, callback.String(), http.StatusSeeOther)
}

func gatewayParam(values url.Values, key, expected string) bool {
	return len(values[key]) == 1 && values.Get(key) == expected
}

func (s *Server) gatewayToken(w http.ResponseWriter, r *http.Request) {
	cfg := s.gatewayBrowser
	if cfg == nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	if err := r.ParseForm(); err != nil || r.URL.RawQuery != "" || len(r.PostForm) != 5 ||
		!gatewayParam(r.PostForm, "grant_type", "authorization_code") || !gatewayParam(r.PostForm, "client_id", cfg.ClientID) ||
		!gatewayParam(r.PostForm, "redirect_uri", cfg.RedirectURL) || len(r.PostForm["code"]) != 1 ||
		!gatewayOAuthValue.MatchString(r.PostForm.Get("code")) || len(r.PostForm["code_verifier"]) != 1 ||
		!gatewayPKCEVerifier.MatchString(r.PostForm.Get("code_verifier")) {
		writeError(w, http.StatusBadRequest, "invalid_gateway_request", "Invalid Gateway token request.")
		return
	}
	codes, supported := s.store.(gatewayCodeStore)
	if !s.desktopJWTSigner.configured() || !supported {
		writeError(w, http.StatusServiceUnavailable, "gateway_login_unavailable", "Gateway login is unavailable.")
		return
	}
	now := s.now().UTC()
	codeHash := tokenHash(r.PostForm.Get("code") + "." + pkceChallenge(r.PostForm.Get("code_verifier")))
	session, err := codes.consumeGatewayCode(r.Context(), codeHash, now)
	if errors.Is(err, ErrNotFound) {
		writeError(w, http.StatusUnauthorized, "invalid_grant", "Gateway code is invalid or expired.")
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "gateway_login_unavailable", "Gateway login is unavailable.")
		return
	}
	user, err := s.store.FindUserBySession(r.Context(), session, now)
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrDisabledUser) {
		writeError(w, http.StatusUnauthorized, "invalid_grant", "Website login is no longer active.")
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "gateway_login_unavailable", "Gateway login is unavailable.")
		return
	}
	subject, err := s.jwtSubject(r.Context(), user.ID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "gateway_login_unavailable", "Gateway login is unavailable.")
		return
	}
	proof, err := s.desktopJWTSigner.issueWithPolicy(identityClaims{GatewaySessionID: session}, subject, now, []string{cfg.ClientID}, gatewayBrowserScope, gatewayCodeTTL)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "gateway_login_unavailable", "Gateway login is unavailable.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id_token": proof.Token})
}

func (s *Server) gatewaySessionStatus(w http.ResponseWriter, r *http.Request) {
	cfg := s.gatewayBrowser
	if cfg == nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if subtle.ConstantTimeCompare([]byte(bearerTokenFromRequest(r)), []byte(cfg.StatusToken)) != 1 {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Gateway service credential required.")
		return
	}
	var input struct {
		Subject string `json:"sub"`
		Session string `json:"sid"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	if json.NewDecoder(r.Body).Decode(&input) != nil || input.Subject == "" || !gatewaySessionHash.MatchString(input.Session) {
		writeError(w, http.StatusBadRequest, "invalid_gateway_request", "Invalid Gateway status request.")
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
	writeError(w, http.StatusServiceUnavailable, "gateway_login_unavailable", "Gateway status is unavailable.")
}
