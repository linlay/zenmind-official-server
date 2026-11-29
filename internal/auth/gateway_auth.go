package auth

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	gatewayAuthorizePath = "/api/auth/gateway/authorize"
	gatewayProofTTL      = 60 * time.Second
	gatewayLoginScope    = "gateway:login"
)

var (
	gatewayClientIDPattern = regexp.MustCompile(`^[A-Za-z0-9._~-]{1,255}$`)
	gatewayCodePattern     = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	gatewayVerifierPattern = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
	gatewaySIDPattern      = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

type GatewayAuthConfig struct {
	ClientID           string
	RedirectURI        string
	SessionStatusToken string
}

func (s *Server) gatewayProofAvailable(w http.ResponseWriter) bool {
	if !gatewayClientIDPattern.MatchString(s.gatewayAuth.ClientID) ||
		s.desktopJWTSigner.privateKey == nil || s.desktopJWTSigner.issuer == "" {
		writeError(w, http.StatusServiceUnavailable, "gateway_auth_unavailable", "Gateway login is unavailable.")
		return false
	}
	return true
}

func (s *Server) gatewayCallback(w http.ResponseWriter) *url.URL {
	if !s.gatewayProofAvailable(w) {
		return nil
	}
	raw := s.gatewayAuth.RedirectURI
	callback, err := url.Parse(raw)
	if err != nil || len(raw) > 2048 || callback.Scheme != "https" || callback.Hostname() == "" ||
		callback.User != nil || strings.Contains(raw, "#") {
		writeError(w, http.StatusServiceUnavailable, "gateway_auth_unavailable", "Gateway callback is unavailable.")
		return nil
	}
	query, err := url.ParseQuery(callback.RawQuery)
	if err != nil || query.Has("code") || query.Has("state") {
		writeError(w, http.StatusServiceUnavailable, "gateway_auth_unavailable", "Gateway callback is unavailable.")
		return nil
	}
	return callback
}

func (s *Server) gatewayIDToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.requireCSRF(w, r) || !s.gatewayProofAvailable(w) {
		return
	}
	user, err := s.currentUser(r)
	if errors.Is(err, ErrNotFound) {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Login required.")
		return
	}
	if !gatewayUserAvailable(w, err) {
		return
	}
	s.writeGatewayProof(w, user.ID, "", s.now().UTC())
}

func (s *Server) gatewayAuthorize(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	callback := s.gatewayCallback(w)
	if callback == nil {
		return
	}
	params, err := url.ParseQuery(r.URL.RawQuery)
	state, challenge := params.Get("state"), params.Get("code_challenge")
	returnTo := gatewayAuthorizePath + "?" + params.Encode()
	if err != nil || len(returnTo) > 2048 || !singleGatewayParams(params, "response_type", "client_id", "redirect_uri", "state", "code_challenge", "code_challenge_method") ||
		params.Get("response_type") != "code" || params.Get("client_id") != s.gatewayAuth.ClientID ||
		params.Get("redirect_uri") != s.gatewayAuth.RedirectURI || state == "" || len(state) > 512 ||
		params.Get("code_challenge_method") != "S256" || !gatewayCodePattern.MatchString(challenge) {
		writeError(w, http.StatusBadRequest, "invalid_request", "Invalid Gateway authorization request.")
		return
	}
	_, err = s.currentUser(r)
	if errors.Is(err, ErrNotFound) {
		login, _ := url.Parse(s.authLoginURL)
		query := login.Query()
		query.Set("return_to", returnTo)
		login.RawQuery = query.Encode()
		http.Redirect(w, r, login.String(), http.StatusFound)
		return
	}
	if !gatewayUserAvailable(w, err) {
		return
	}
	session, _ := s.sessionToken(r)
	code, err := randomToken()
	if err == nil {
		err = s.store.SaveGatewayCode(r.Context(), tokenHash(code), tokenHash(session), s.gatewayAuth.ClientID, s.gatewayAuth.RedirectURI, challenge, s.now().UTC())
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "gateway_auth_unavailable", "Unable to save Gateway authorization code.")
		return
	}
	query := callback.Query()
	query.Set("code", code)
	query.Set("state", state)
	callback.RawQuery = query.Encode()
	http.Redirect(w, r, callback.String(), http.StatusFound)
}

func (s *Server) gatewayToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.gatewayCallback(w) == nil {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "Invalid Gateway token request.")
		return
	}
	params := r.PostForm
	code, verifier := params.Get("code"), params.Get("code_verifier")
	clientID, redirectURI := params.Get("client_id"), params.Get("redirect_uri")
	if !singleGatewayParams(params, "grant_type", "code", "client_id", "redirect_uri", "code_verifier") ||
		params.Get("grant_type") != "authorization_code" || !gatewayCodePattern.MatchString(code) {
		writeError(w, http.StatusBadRequest, "invalid_request", "Invalid Gateway token request.")
		return
	}
	if clientID != s.gatewayAuth.ClientID || redirectURI != s.gatewayAuth.RedirectURI || !gatewayVerifierPattern.MatchString(verifier) {
		writeError(w, http.StatusBadRequest, "invalid_grant", "Gateway authorization code is invalid.")
		return
	}
	now := s.now().UTC()
	userID, sid, err := s.store.ConsumeGatewayCode(r.Context(), tokenHash(code), clientID, redirectURI, pkceChallenge(verifier), now)
	if errors.Is(err, ErrNotFound) {
		writeError(w, http.StatusBadRequest, "invalid_grant", "Gateway authorization code is invalid.")
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "gateway_auth_unavailable", "Unable to consume Gateway authorization code.")
		return
	}
	s.writeGatewayProof(w, userID, sid, now)
}

func (s *Server) gatewaySessionStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	expected := s.gatewayAuth.SessionStatusToken
	if expected == "" || expected == s.ssoBridgeToken || expected == s.marketProxyToken {
		writeError(w, http.StatusServiceUnavailable, "gateway_auth_unavailable", "Gateway session status is unavailable.")
		return
	}
	if subtle.ConstantTimeCompare([]byte(expected), []byte(bearerTokenFromRequest(r))) != 1 {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeError(w, http.StatusUnauthorized, "unauthorized", "Gateway service authentication required.")
		return
	}
	var req struct {
		Sub string `json:"sub"`
		SID string `json:"sid"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "Invalid Gateway session status request.")
		return
	}
	userID, err := strconv.ParseInt(strings.TrimPrefix(req.Sub, "user:"), 10, 64)
	if err != nil || userID <= 0 || req.Sub != "user:"+strconv.FormatInt(userID, 10) || !gatewaySIDPattern.MatchString(req.SID) {
		writeError(w, http.StatusBadRequest, "invalid_request", "Invalid Gateway session status request.")
		return
	}
	active, err := s.store.GatewaySessionActive(r.Context(), userID, req.SID, s.now().UTC())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "session_unavailable", "Unable to check Gateway session status.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"active": active})
}

func (s *Server) writeGatewayProof(w http.ResponseWriter, userID int64, sid string, now time.Time) {
	registered, err := s.desktopJWTSigner.newClaims(userID, []string{s.gatewayAuth.ClientID}, now, now.Add(gatewayProofTTL))
	if err == nil {
		claims := struct {
			Scope string `json:"scope"`
			SID   string `json:"sid,omitempty"`
			jwt.RegisteredClaims
		}{Scope: gatewayLoginScope, SID: sid, RegisteredClaims: registered}
		var proof string
		proof, err = s.desktopJWTSigner.sign(claims)
		if err == nil {
			writeJSON(w, http.StatusOK, map[string]string{"id_token": proof})
			return
		}
	}
	writeError(w, http.StatusServiceUnavailable, "gateway_auth_unavailable", "Unable to sign Gateway login proof.")
}

func gatewayUserAvailable(w http.ResponseWriter, err error) bool {
	if errors.Is(err, ErrDisabledUser) {
		writeError(w, http.StatusForbidden, "account_disabled", "This account is disabled.")
		return false
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "session_unavailable", "Unable to read login session.")
		return false
	}
	return true
}

func singleGatewayParams(params url.Values, fields ...string) bool {
	for _, field := range fields {
		if len(params[field]) != 1 {
			return false
		}
	}
	return true
}
