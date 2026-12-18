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
	"github.com/linlay/zenmind-official-server/internal/config"
)

func (s *Server) oidcProviderReady(w http.ResponseWriter) bool {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if len(s.oidcClients) == 0 || !s.identitySigner.configured() {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return false
	}
	return true
}

func oauthError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

func (s *Server) oidcDiscovery(w http.ResponseWriter, _ *http.Request) {
	if !s.oidcProviderReady(w) {
		return
	}
	i := s.identitySigner.issuer
	metadata := map[string]any{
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
	}
	s.addClientMetadata(metadata, i)
	writeJSON(w, 200, metadata)
}

func (s *Server) oidcJWKS(w http.ResponseWriter, _ *http.Request) {
	if !s.oidcProviderReady(w) {
		return
	}
	signer := s.identitySigner
	key := signer.privateKey.PublicKey
	writeJSON(w, 200, map[string]any{"keys": []map[string]string{{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": signer.keyID, "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())}}})
}

func oidcCodeHash(code, client, redirect, challenge string) string {
	return tokenHash(strings.Join([]string{code, client, redirect, challenge}, "\x00"))
}

func (s *Server) oidcAuthorize(w http.ResponseWriter, r *http.Request) {
	if !s.oidcProviderReady(w) {
		return
	}
	w.Header().Set("Referrer-Policy", "no-referrer")
	q, err := url.ParseQuery(r.URL.RawQuery)
	redirect, state, nonce := q.Get("redirect_uri"), q.Get("state"), q.Get("nonce")
	client := q.Get("client_id")
	web := s.isWebClient(client)
	if err != nil || len(q["client_id"]) != 1 || len(q["redirect_uri"]) != 1 || !s.registeredRedirect(client, redirect) {
		oauthError(w, 400, "invalid_request")
		return
	}
	if !s.tokenPolicy(client).Allows("authorization_code") {
		oauthError(w, 400, "unauthorized_client")
		return
	}
	answer := func(values map[string]string) {
		http.Redirect(w, r, buildOIDCCallbackURL(redirect, state, values), http.StatusSeeOther)
	}
	if (web && (nonce == "" || state == "")) || !singleParam(q, "response_type", "code") || !singleParam(q, "code_challenge_method", "S256") || len(q["code_challenge"]) != 1 || !oauthCodeValue.MatchString(q.Get("code_challenge")) || len(q["nonce"]) > 1 || len(nonce) > 255 || len(q["state"]) > 1 || len(state) > 512 {
		answer(map[string]string{"error": "invalid_request"})
		return
	}
	scopes := strings.Fields(q.Get("scope"))
	slices.Sort(scopes)
	scopes = slices.Compact(scopes)
	if len(q["scope"]) != 1 || !s.permittedScopes(client, scopes) {
		answer(map[string]string{"error": "invalid_scope"})
		return
	}
	if web && !s.rateLimiter.allow("oidc-web-authorize:"+s.requestIP(r), s.loginPolicy.WebAuthorize, s.now()) {
		oauthError(w, http.StatusTooManyRequests, "temporarily_unavailable")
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
	code, err := randomToken()
	if err == nil {
		hash := oidcCodeHash(code, client, redirect, q.Get("code_challenge"))
		now := s.now().UTC()
		if web {
			err = s.saveWebGrant(r, client, hash, nonce, strings.Join(scopes, " "), now)
		} else {
			err = s.saveNativeGrant(r, client, hash, user.ID, nonce, strings.Join(scopes, " "), now)
		}
	}
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	answer(map[string]string{"code": code})
}

func (s *Server) oidcClientForm(w http.ResponseWriter, r *http.Request) (url.Values, bool) {
	if !s.oidcProviderReady(w) {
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
	client := r.PostForm.Get("client_id")
	if client == "" || s.oidcClients[client] == nil {
		oauthError(w, 400, "invalid_client")
		return nil, false
	}
	return r.PostForm, true
}

func (s *Server) oidcToken(w http.ResponseWriter, r *http.Request) {
	form, ok := s.oidcClientForm(w, r)
	if !ok {
		return
	}
	client := form.Get("client_id")
	grantType := form.Get("grant_type")
	if grantType != "authorization_code" && grantType != "refresh_token" && grantType != config.TokenExchangeGrant {
		oauthError(w, 400, "unsupported_grant_type")
		return
	}
	if !s.tokenPolicy(client).Allows(grantType) {
		oauthError(w, 400, "unauthorized_client")
		return
	}
	if grantType == config.TokenExchangeGrant {
		s.exchangeOfflineGrant(w, r, form)
		return
	}
	if form.Has("grant_id") || form.Has("next_refresh_token") {
		s.refreshOfflineGrant(w, r, form)
		return
	}
	if !s.authenticateLoginClient(w, r, client) {
		return
	}
	web := s.isWebClient(client)
	var hash string
	refresh := false
	switch grantType {
	case "authorization_code":
		if !oauthCodeValue.MatchString(form.Get("code")) || !pkceVerifierValue.MatchString(form.Get("code_verifier")) || !s.registeredRedirect(client, form.Get("redirect_uri")) {
			oauthError(w, 400, "invalid_grant")
			return
		}
		hash = oidcCodeHash(form.Get("code"), client, form.Get("redirect_uri"), pkceChallenge(form.Get("code_verifier")))
	case "refresh_token":
		refresh = true
		if !oauthCodeValue.MatchString(form.Get("refresh_token")) {
			oauthError(w, 400, "invalid_grant")
			return
		}
		hash = tokenHash(client + "\x00" + form.Get("refresh_token"))
	default:
		oauthError(w, 400, "unsupported_grant_type")
		return
	}
	st, ok := s.store.(oidcGrantStore)
	if !ok {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	next, err := randomToken()
	if err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	nextHash := tokenHash(client + "\x00" + next)
	now := s.now().UTC()
	if web && !refresh {
		err = s.prepareWebOIDCGrant(r, client, st, hash, now)
	}
	var response map[string]any
	if err == nil {
		err = st.rotateOIDCGrant(r.Context(), hash, refresh, web, nextHash, now, now.Add(policyDuration(s.tokenPolicy(client).RefreshTTL, s.sessionTTL)), func(grant oidcGrant, role string) error {
			var issueErr error
			response, issueErr = s.oidcTokenResponse(client, grant, role, next, refresh, now)
			return issueErr
		})
	}
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrDisabledUser) {
		oauthError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	if err != nil {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) signIDToken(client, sub, nonce, sid string, now time.Time, ttl time.Duration) (string, error) {
	signer := s.identitySigner
	iat := now.Unix()
	claims := jwt.MapClaims{"iss": signer.issuer, "sub": sub, "aud": client, "iat": iat, "exp": iat + int64(ttl/time.Second)}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	if sid != "" {
		claims["sid"] = sid
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = signer.keyID
	return token.SignedString(signer.privateKey)
}

func (s *Server) oidcRevoke(w http.ResponseWriter, r *http.Request) {
	form, ok := s.oidcClientForm(w, r)
	if !ok || !s.authenticateLoginClient(w, r, form.Get("client_id")) {
		return
	}
	st, ok := s.store.(oidcGrantStore)
	if !ok {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	if err := st.revokeOIDCRefresh(r.Context(), tokenHash(form.Get("client_id")+"\x00"+form.Get("token"))); err != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	w.WriteHeader(200)
}
