package auth

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/linlay/zenmind-official-server/internal/config"
)

// Only the registered primary client may request offline access. The service
// audience and allowed scope are issuer policy, never taken from a refresh.
const (
	legacyExchangeScope = "models:invoke"
	idTokenType         = "urn:ietf:params:oauth:token-type:id_token"
	accessTokenType     = "urn:ietf:params:oauth:token-type:access_token"
)

func (s *Server) exchangePolicy() (scope, audience string, ttl time.Duration) {
	scope, audience, ttl = legacyExchangeScope, s.identitySigner.serviceAudience, s.offlineAccessTTL
	if c := s.webOIDCClient; c != nil {
		if p := s.tokenPolicies[c.ClientID].Exchange; p != nil {
			scope = p.Scope
			if p.Audience != "" {
				audience = p.Audience
			}
			ttl = policyDuration(p.AccessTTL, ttl)
		}
	}
	return
}

type offlineGrantKey struct {
	GrantID       string
	Subject       string
	legacyBinding string
	policyBinding string
	allowLegacy   bool
	maxAge        time.Duration
}

// Bind the saved permission to the registered client and target. Changing
// privileges requires a new authorization. Changing lifetime alone does not.
func (s *Server) grantKey(id, subject string) offlineGrantKey {
	scope, audience, _ := s.exchangePolicy()
	digest := sha256.Sum256([]byte(s.webOIDCClient.ClientID + "\x00" + scope + "\x00" + audience))
	var maxAge time.Duration
	if p := s.tokenPolicies[s.webOIDCClient.ClientID].Exchange; p != nil {
		maxAge = policyDuration(p.RefreshTTL, 0)
	}
	return offlineGrantKey{GrantID: id, Subject: subject, maxAge: maxAge, policyBinding: "p:" + hex.EncodeToString(digest[:16]),
		allowLegacy: scope == legacyExchangeScope && audience == s.identitySigner.serviceAudience}
}

func canonicalGrantID(raw string) bool {
	id, err := uuid.Parse(raw)
	return err == nil && id != uuid.Nil && id.String() == raw
}

func (s *Server) authenticateOfflineClient(w http.ResponseWriter, r *http.Request) bool {
	w.Header().Set("Cache-Control", "no-store")
	c := s.webOIDCClient
	if c == nil || c.OfflineGrantToken == "" {
		http.NotFound(w, r)
		return false
	}
	if subtle.ConstantTimeCompare([]byte(bearerTokenFromRequest(r)), []byte(c.OfflineGrantToken)) != 1 {
		oauthError(w, 401, "invalid_client")
		return false
	}
	return true
}

func decodeGrantRequest(w http.ResponseWriter, r *http.Request, v any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
	d.DisallowUnknownFields()
	return d.Decode(v) == nil && d.Decode(new(any)) == io.EOF
}

func offlineGrantError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrDisabledUser) || errors.Is(err, errOfflineExpired) {
		status := http.StatusForbidden
		if r.URL.Path == "/oauth2/token" {
			status = http.StatusBadRequest
		}
		if errors.Is(err, errOfflineExpired) {
			writeJSON(w, status, map[string]any{"error": "invalid_grant", "grant_expired": true})
			return
		}
		oauthError(w, status, "invalid_grant")
	} else {
		oauthError(w, 503, "temporarily_unavailable")
	}
}

func (s *Server) offlineGrant(w http.ResponseWriter, r *http.Request) {
	if !s.authenticateOfflineClient(w, r) {
		return
	}
	var in struct {
		ClientID string `json:"client_id"`
		GrantID  string `json:"grant_id"`
		Subject  string `json:"sub"`
	}
	if !decodeGrantRequest(w, r, &in) {
		oauthError(w, 400, "invalid_request")
		return
	}
	if in.ClientID != s.webOIDCClient.ClientID {
		oauthError(w, 401, "invalid_client")
		return
	}
	switch r.PathValue("action") {
	case "status", "revoke":
		s.manageOfflineGrant(w, r, s.grantKey(in.GrantID, in.Subject))
	default:
		http.NotFound(w, r)
	}
}

// Exchange a signed ID token for an access token. The two private fields
// reserve the client's offline grant and make enrollment safe to retry.
func (s *Server) exchangeOfflineGrant(w http.ResponseWriter, r *http.Request, f url.Values) {
	if !s.authenticateOfflineClient(w, r) {
		return
	}
	client := s.webOIDCClient.ClientID
	if f.Get("client_id") != client {
		oauthError(w, 401, "invalid_client")
		return
	}
	for field := range f {
		switch field {
		case "client_id", "grant_type", "subject_token", "subject_token_type", "requested_token_type", "scope", "audience", "grant_id", "refresh_hash":
		default:
			oauthError(w, 400, "invalid_request")
			return
		}
	}
	scope, audience, _ := s.exchangePolicy()
	if f.Get("scope") != scope {
		oauthError(w, 400, "invalid_scope")
		return
	}
	if f.Get("audience") != audience {
		oauthError(w, 400, "invalid_target")
		return
	}
	if f.Get("subject_token_type") != idTokenType || (f.Has("requested_token_type") && f.Get("requested_token_type") != accessTokenType) || !canonicalGrantID(f.Get("grant_id")) {
		oauthError(w, 400, "invalid_request")
		return
	}
	signer := s.identitySigner
	var claims struct {
		jwt.RegisteredClaims
		SID string `json:"sid"`
	}
	_, err := jwt.ParseWithClaims(f.Get("subject_token"), &claims, func(t *jwt.Token) (any, error) {
		if t.Header["kid"] != signer.keyID {
			return nil, ErrNotFound
		}
		return &signer.privateKey.PublicKey, nil
	}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithExpirationRequired(), jwt.WithIssuer(signer.issuer), jwt.WithAudience(client), jwt.WithTimeFunc(s.now))
	if err != nil || len(claims.Audience) != 1 || !oidcSessionHash.MatchString(claims.SID) || claims.Subject == "" {
		oauthError(w, 400, "invalid_grant")
		return
	}
	s.enrollOfflineGrant(w, r, s.grantKey(f.Get("grant_id"), claims.Subject), claims.SID, f.Get("refresh_hash"))
}

func (s *Server) enrollOfflineGrant(w http.ResponseWriter, r *http.Request, k offlineGrantKey, sid, hash string) {
	if !s.offlineAllowed(k) {
		oauthError(w, 400, "unauthorized_client")
		return
	}
	// Older callers can request just one access token with a live session.
	oneShot := k.legacyBinding != "" && k.GrantID == "" && hash == ""
	if !oidcSessionHash.MatchString(sid) || k.Subject == "" || (!oneShot && (!canonicalGrantID(k.GrantID) || !oidcSessionHash.MatchString(hash))) {
		oauthError(w, 400, "invalid_request")
		return
	}
	if !s.offlineSignerReady(w) {
		return
	}
	user, err := s.store.FindUserBySession(r.Context(), sid, s.now().UTC())
	if err != nil {
		offlineGrantError(w, r, err)
		return
	}
	subject, err := s.jwtSubject(r.Context(), user.ID)
	if err != nil {
		offlineGrantError(w, r, err)
		return
	}
	if subject != k.Subject || !user.Enabled {
		offlineGrantError(w, r, ErrNotFound)
		return
	}
	if !oneShot {
		st, ok := s.store.(offlineGrantStore)
		if !ok {
			oauthError(w, 503, "temporarily_unavailable")
			return
		}
		if err := st.enrollOfflineGrant(r.Context(), k, user.ID, hash); err != nil {
			offlineGrantError(w, r, err)
			return
		}
	}
	s.issueOfflineAccess(w, k)
}

func (s *Server) manageOfflineGrant(w http.ResponseWriter, r *http.Request, k offlineGrantKey) {
	if !canonicalGrantID(k.GrantID) {
		oauthError(w, 400, "invalid_request")
		return
	}
	st, ok := s.store.(offlineGrantStore)
	if !ok {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	var err error
	if r.PathValue("action") != "revoke" && !s.offlineAllowed(k) {
		oauthError(w, 403, "invalid_grant")
		return
	}
	if r.PathValue("action") == "revoke" {
		err = st.revokeOfflineGrant(r.Context(), k)
	} else {
		err = st.checkOfflineGrant(r.Context(), k, "", "")
	}
	if err != nil {
		offlineGrantError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) refreshOfflineGrant(w http.ResponseWriter, r *http.Request, form url.Values) {
	if !s.authenticateOfflineClient(w, r) {
		return
	}
	if form.Get("client_id") != s.webOIDCClient.ClientID {
		oauthError(w, 401, "invalid_client")
		return
	}
	if form.Get("grant_type") != "refresh_token" {
		oauthError(w, 400, "invalid_request")
		return
	}
	for field := range form {
		switch field {
		case "client_id", "grant_type", "grant_id", "sub", "refresh_token", "next_refresh_token":
		default:
			oauthError(w, 400, "invalid_request")
			return
		}
	}
	k := s.grantKey(form.Get("grant_id"), form.Get("sub"))
	s.rotateOfflineGrant(w, r, k, form.Get("refresh_token"), form.Get("next_refresh_token"))
}

func (s *Server) rotateOfflineGrant(w http.ResponseWriter, r *http.Request, k offlineGrantKey, current, next string) {
	if !s.offlineAllowed(k) {
		oauthError(w, 400, "unauthorized_client")
		return
	}
	if !canonicalGrantID(k.GrantID) || k.Subject == "" || !oauthCodeValue.MatchString(current) || !oauthCodeValue.MatchString(next) || current == next {
		oauthError(w, 400, "invalid_request")
		return
	}
	if !s.offlineSignerReady(w) {
		return
	}
	st, ok := s.store.(offlineGrantStore)
	if !ok {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	if err := st.checkOfflineGrant(r.Context(), k, tokenHash(current), tokenHash(next)); err != nil {
		offlineGrantError(w, r, err)
		return
	}
	s.issueOfflineAccess(w, k)
}

func (s *Server) offlineSignerReady(w http.ResponseWriter) bool {
	if !s.oidcProviderReady(w) {
		return false
	}
	if _, audience, _ := s.exchangePolicy(); audience == "" {
		oauthError(w, 503, "temporarily_unavailable")
		return false
	}
	return true
}

func (s *Server) issueOfflineAccess(w http.ResponseWriter, k offlineGrantKey) {
	claims := identityClaims{}
	if k.legacyBinding != "" {
		claims.legacyAccessClaims = &legacyAccessClaims{Binding: k.legacyBinding}
	} else {
		claims.GrantID = k.GrantID
		claims.ClientID = s.webOIDCClient.ClientID
	}
	scope, audience, ttl := s.exchangePolicy()
	if k.legacyBinding != "" {
		scope, audience = legacyExchangeScope, s.identitySigner.serviceAudience
	}
	access, err := s.identitySigner.issueWithPolicy(claims, k.Subject, s.now().UTC(), []string{audience}, scope, ttl)
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	out := map[string]any{"access_token": access.Token, "token_type": "Bearer", "scope": access.Scope, "expires_in": int64(ttl / time.Second)}
	if k.legacyBinding == "" {
		out["issued_token_type"] = accessTokenType
	}
	writeJSON(w, 200, out)
}

func (s *Server) offlineAllowed(k offlineGrantKey) bool {
	p := s.tokenPolicies[s.webOIDCClient.ClientID]
	return p.Allows(config.TokenExchangeGrant) && p.Allows("refresh_token") && (k.legacyBinding == "" || s.grantKey("", "").allowLegacy)
}
