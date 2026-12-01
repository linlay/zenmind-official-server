package auth

import (
	"encoding/base64"
	"errors"
	"math/big"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func (s *Server) desktopProviderReady(w http.ResponseWriter) bool {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if s.desktopClientID == "" || !s.desktopJWTSigner.configured() {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return false
	}
	return true
}

func oauthError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

func (s *Server) desktopDiscovery(w http.ResponseWriter, _ *http.Request) {
	if !s.desktopProviderReady(w) {
		return
	}
	i := s.desktopJWTSigner.issuer
	writeJSON(w, 200, map[string]any{
		"issuer":                                i,
		"authorization_endpoint":                i + "/oauth2/authorize",
		"token_endpoint":                        i + "/oauth2/token",
		"revocation_endpoint":                   i + "/oauth2/revoke",
		"userinfo_endpoint":                     i + "/api/userinfo",
		"jwks_uri":                              i + "/oauth2/jwks",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"none"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"scopes_supported":                      []string{"openid", "profile", "email"},
	})
}

func (s *Server) desktopJWKS(w http.ResponseWriter, _ *http.Request) {
	if !s.desktopProviderReady(w) {
		return
	}
	signer := s.desktopJWTSigner
	key := signer.privateKey.PublicKey
	writeJSON(w, 200, map[string]any{"keys": []map[string]string{{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": signer.keyID, "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())}}})
}

func desktopCodeHash(code, client, redirect, challenge string) string {
	return tokenHash(strings.Join([]string{code, client, redirect, challenge}, "\x00"))
}

func (s *Server) desktopAuthorize(w http.ResponseWriter, r *http.Request) {
	if !s.desktopProviderReady(w) {
		return
	}
	w.Header().Set("Referrer-Policy", "no-referrer")
	q, err := url.ParseQuery(r.URL.RawQuery)
	redirect, state, nonce := q.Get("redirect_uri"), q.Get("state"), q.Get("nonce")
	if err != nil || !gatewayParam(q, "client_id", s.desktopClientID) || len(q["redirect_uri"]) != 1 || !isAllowedDesktopCallbackURL(redirect) {
		oauthError(w, 400, "invalid_request")
		return
	}
	answer := func(values map[string]string) {
		http.Redirect(w, r, buildDesktopCallbackURL(desktopOAuthContext{CallbackURL: redirect, DesktopState: state}, values), http.StatusSeeOther)
	}
	if !gatewayParam(q, "response_type", "code") || !gatewayParam(q, "code_challenge_method", "S256") || len(q["code_challenge"]) != 1 || !gatewayOAuthValue.MatchString(q.Get("code_challenge")) || len(q["nonce"]) > 1 || len(nonce) > 255 || len(q["state"]) > 1 || len(state) > 512 {
		answer(map[string]string{"error": "invalid_request"})
		return
	}
	scopes := strings.Fields(q.Get("scope"))
	slices.Sort(scopes)
	scopes = slices.Compact(scopes)
	if len(q["scope"]) != 1 || !slices.Contains(scopes, "openid") || slices.ContainsFunc(scopes, func(scope string) bool { return scope != "openid" && scope != "email" && scope != "profile" }) {
		answer(map[string]string{"error": "invalid_scope"})
		return
	}
	user, err := s.currentUser(r)
	if errors.Is(err, ErrNotFound) {
		login, _ := url.Parse(s.authLoginURL)
		params := login.Query()
		params.Set("return_to", r.URL.RequestURI())
		login.RawQuery = params.Encode()
		http.Redirect(w, r, login.String(), http.StatusSeeOther)
		return
	}
	if errors.Is(err, ErrDisabledUser) {
		answer(map[string]string{"error": "access_denied"})
		return
	}
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	grantStore, ok := s.store.(desktopGrantStore)
	if !ok {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	sub, err := s.jwtSubject(r.Context(), user.ID)
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	code, err := randomToken()
	if err == nil {
		now := s.now().UTC()
		err = grantStore.createDesktopGrant(r.Context(), desktopCodeHash(code, s.desktopClientID, redirect, q.Get("code_challenge")), desktopGrant{UserID: user.ID, Subject: sub, Nonce: nonce, Scope: strings.Join(scopes, " ")}, now, now.Add(s.desktopTicketTTL))
	}
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	answer(map[string]string{"code": code})
}

func (s *Server) desktopClientForm(w http.ResponseWriter, r *http.Request) (url.Values, bool) {
	if !s.desktopProviderReady(w) {
		return nil, false
	}
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	r.Body = http.MaxBytesReader(w, r.Body, 16384)
	if err != nil || mt != "application/x-www-form-urlencoded" || r.ParseForm() != nil {
		oauthError(w, 400, "invalid_request")
		return nil, false
	}
	for _, v := range r.PostForm {
		if len(v) != 1 {
			oauthError(w, 400, "invalid_request")
			return nil, false
		}
	}
	if r.PostForm.Get("client_id") != s.desktopClientID {
		oauthError(w, 400, "invalid_client")
		return nil, false
	}
	return r.PostForm, true
}

func (s *Server) desktopToken(w http.ResponseWriter, r *http.Request) {
	form, ok := s.desktopClientForm(w, r)
	if !ok {
		return
	}
	st, ok := s.store.(desktopGrantStore)
	if !ok {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	var hash string
	refresh := false
	switch form.Get("grant_type") {
	case "authorization_code":
		if !gatewayOAuthValue.MatchString(form.Get("code")) || !gatewayPKCEVerifier.MatchString(form.Get("code_verifier")) || !isAllowedDesktopCallbackURL(form.Get("redirect_uri")) {
			oauthError(w, 400, "invalid_grant")
			return
		}
		hash = desktopCodeHash(form.Get("code"), s.desktopClientID, form.Get("redirect_uri"), pkceChallenge(form.Get("code_verifier")))
	case "refresh_token":
		refresh = true
		if !gatewayOAuthValue.MatchString(form.Get("refresh_token")) {
			oauthError(w, 400, "invalid_grant")
			return
		}
		hash = tokenHash(s.desktopClientID + "\x00" + form.Get("refresh_token"))
	default:
		oauthError(w, 400, "unsupported_grant_type")
		return
	}
	next, err := randomToken()
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	nextHash := tokenHash(s.desktopClientID + "\x00" + next)
	now := s.now().UTC()
	var response map[string]any
	err = st.rotateDesktopGrant(r.Context(), hash, refresh, nextHash, now, now.Add(s.sessionTTL), func(grant desktopGrant, role string) error {
		var issueErr error
		response, issueErr = s.desktopTokenResponse(grant, role, next, !refresh, now)
		return issueErr
	})
	if errors.Is(err, ErrNotFound) {
		oauthError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	if err != nil {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) desktopTokenResponse(grant desktopGrant, role, refresh string, includeID bool, now time.Time) (map[string]any, error) {
	signer := s.desktopJWTSigner
	// The registered first-party client receives the existing business permissions.
	// Only requested OIDC profile claims are exposed by UserInfo.
	scope := grant.Scope + " " + desktopBusinessScope
	claims := identityClaims{}
	if role != "" && role != "user" {
		claims.Role = &role
	}
	access, err := signer.issueWithPolicy(claims, grant.Subject, now, signer.audiences, scope, signer.ttl)
	if err != nil {
		return nil, err
	}
	response := map[string]any{"access_token": access.Token, "token_type": "Bearer", "expires_in": int64(access.ExpiresAt.Sub(now) / time.Second), "refresh_token": refresh, "scope": scope}
	if includeID {
		claims := jwt.MapClaims{"iss": signer.issuer, "sub": grant.Subject, "aud": s.desktopClientID, "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix()}
		if grant.Nonce != "" {
			claims["nonce"] = grant.Nonce
		}
		id := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		id.Header["kid"] = signer.keyID
		raw, err := id.SignedString(signer.privateKey)
		if err != nil {
			return nil, err
		}
		response["id_token"] = raw
	}
	return response, nil
}

func (s *Server) desktopRevoke(w http.ResponseWriter, r *http.Request) {
	form, ok := s.desktopClientForm(w, r)
	if !ok {
		return
	}
	st, ok := s.store.(desktopGrantStore)
	if !ok {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	if err := st.revokeDesktopRefresh(r.Context(), tokenHash(s.desktopClientID+"\x00"+form.Get("token"))); err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	w.WriteHeader(200)
}
