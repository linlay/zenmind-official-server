package auth

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/linlay/zenmind-official-server/internal/config"
)

func policyDuration(value *time.Duration, fallback time.Duration) time.Duration {
	if value != nil {
		return *value
	}
	return fallback
}

func (s *Server) codeTTL(client string) time.Duration {
	return policyDuration(s.tokenPolicies[client].CodeTTL, s.desktopTicketTTL)
}

func (s *Server) webClient(id string) *WebOIDCClient {
	for _, registration := range []*WebOIDCClient{s.webOIDCClient, s.localGateway} {
		if registration != nil && id != "" && id == registration.ClientID {
			return registration
		}
	}
	return nil
}

func (s *Server) isWebClient(id string) bool {
	return s.webClient(id) != nil
}

func (s *Server) registeredRedirect(client, redirect string) bool {
	if registration := s.webClient(client); registration != nil {
		return redirect == registration.RedirectURL
	}
	return client != "" && client == s.desktopClientID && isAllowedDesktopCallbackURL(redirect)
}

func (s *Server) saveNativeGrant(r *http.Request, hash string, userID int64, nonce, scope string, now time.Time) error {
	grants, ok := s.store.(oidcGrantStore)
	if !ok {
		return errors.New("native grant store unavailable")
	}
	subject, err := s.jwtSubject(r.Context(), userID)
	if err != nil {
		return err
	}
	return grants.createOIDCGrant(r.Context(), hash, oidcGrant{UserID: userID, Subject: subject, Nonce: nonce, Scope: scope}, now, now.Add(s.codeTTL(s.desktopClientID)))
}

func (s *Server) oidcTokenResponse(client string, grant oidcGrant, role, nextRefresh string, refreshing bool, now time.Time) (map[string]any, error) {
	if !s.permittedScopes(client, strings.Fields(grant.Scope)) {
		return nil, ErrNotFound
	}
	signer := s.identitySigner
	idTTL, accessTTL := s.desktopIDTokenTTL, signer.ttl
	audiences := signer.audiences
	scope := grant.Scope
	claims := identityClaims{}
	if s.isWebClient(client) {
		idTTL, accessTTL = s.webIDTokenTTL, 5*time.Minute
		if s.localGateway != nil && client == s.localGateway.ClientID && s.localIDTokenTTL > 0 {
			idTTL = s.localIDTokenTTL
		}
		audiences = []string{signer.issuer + "/api/userinfo"}
	} else {
		extra := desktopBusinessScope
		if configured := s.tokenPolicies[client].ServiceScopes; configured != nil {
			extra = strings.Join(configured, " ")
		}
		if extra != "" {
			scope += " " + extra
		}
		if role != "" && role != "user" {
			claims.Role = &role
		}
	}
	accessTTL = policyDuration(s.tokenPolicies[client].AccessTTL, accessTTL)
	access, err := signer.issueWithPolicy(claims, grant.Subject, now, audiences, scope, accessTTL)
	if err != nil {
		return nil, err
	}
	nonce := grant.Nonce
	if refreshing {
		nonce = ""
	}
	id, err := s.signIDToken(client, grant.Subject, nonce, grant.SessionHash, now, idTTL)
	if err != nil {
		return nil, err
	}
	response := map[string]any{"id_token": id, "access_token": access.Token, "token_type": "Bearer", "expires_in": int64(access.ExpiresAt.Sub(now) / time.Second), "scope": scope}
	if s.tokenPolicies[client].Allows("refresh_token") {
		response["refresh_token"] = nextRefresh
	}
	return response, nil
}

func (s *Server) hasOIDCClients() bool {
	return s.desktopClientID != "" || s.webOIDCClient != nil || s.localGateway != nil
}

func (s *Server) validateOIDCClient(w http.ResponseWriter, r *http.Request, client string) bool {
	if client == "" || (client != s.desktopClientID && !s.isWebClient(client)) {
		oauthError(w, 400, "invalid_client")
		return false
	}
	if s.localGateway != nil && client == s.localGateway.ClientID && !s.localGateway.acceptsCredential(bearerTokenFromRequest(r)) {
		oauthError(w, 401, "invalid_client")
		return false
	}
	return true
}

func (s *Server) addClientMetadata(metadata map[string]any, issuer string) {
	ids := []string{s.desktopClientID}
	for _, c := range []*WebOIDCClient{s.webOIDCClient, s.localGateway} {
		if c != nil {
			ids = append(ids, c.ClientID)
			metadata["session_status_endpoint"] = issuer + "/api/auth/session-status"
		}
	}
	var scopes []string
	for _, id := range ids {
		if id == "" {
			continue
		}
		for _, scope := range s.loginScopes(id) {
			if !slices.Contains(scopes, scope) {
				scopes = append(scopes, scope)
			}
		}
	}
	var allowed []string
	for _, g := range []string{"authorization_code", "refresh_token"} {
		for _, id := range ids {
			if id != "" && s.tokenPolicies[id].Allows(g) {
				allowed = append(allowed, g)
				break
			}
		}
	}
	if c := s.webOIDCClient; c != nil && c.OfflineGrantToken != "" && s.tokenPolicies[c.ClientID].Allows(config.TokenExchangeGrant) {
		allowed = append(allowed, config.TokenExchangeGrant)
		scope, _, _ := s.exchangePolicy()
		if !slices.Contains(scopes, scope) {
			scopes = append(scopes, scope)
		}
	}
	metadata["grant_types_supported"] = allowed
	metadata["scopes_supported"] = scopes
}

func (s *Server) loginScopes(client string) []string {
	if configured := s.tokenPolicies[client].AllowedScopes; configured != nil {
		return configured
	}
	if s.isWebClient(client) {
		return []string{"openid", "email"}
	}
	return []string{"openid", "profile", "email"}
}
func (s *Server) permittedScopes(client string, scopes []string) bool {
	allowed := s.loginScopes(client)
	return slices.Contains(scopes, "openid") && !slices.ContainsFunc(scopes, func(scope string) bool { return !slices.Contains(allowed, scope) })
}
