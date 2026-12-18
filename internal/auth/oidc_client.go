package auth

import (
	"errors"
	"maps"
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
	return policyDuration(s.tokenPolicy(client).CodeTTL, s.desktopTicketTTL)
}

func (s *Server) tokenPolicy(id string) config.TokenPolicy {
	if c := s.oidcClients[id]; c != nil {
		return c.Policy
	}
	return config.TokenPolicy{}
}

func (s *Server) isWebClient(id string) bool {
	c := s.oidcClients[id]
	return c != nil && c.ClientType == "web"
}

func (s *Server) hasClientType(kind string) bool {
	for _, c := range s.oidcClients {
		if c.ClientType == kind {
			return true
		}
	}
	return false
}

func (s *Server) registeredRedirect(client, redirect string) bool {
	c := s.oidcClients[client]
	if c == nil {
		return false
	}
	if c.ClientType == "web" {
		return redirect == c.RedirectURL
	}
	return c.ClientType == "native" && isAllowedDesktopCallbackURL(redirect)
}

func (s *Server) saveNativeGrant(r *http.Request, client, hash string, userID int64, nonce, scope string, now time.Time) error {
	grants, ok := s.store.(oidcGrantStore)
	if !ok {
		return errors.New("native grant store unavailable")
	}
	subject, err := s.jwtSubject(r.Context(), userID)
	if err != nil {
		return err
	}
	return grants.createOIDCGrant(r.Context(), hash, oidcGrant{UserID: userID, Subject: subject, Nonce: nonce, Scope: scope}, now, now.Add(s.codeTTL(client)))
}

func (s *Server) oidcTokenResponse(client string, grant oidcGrant, role, nextRefresh string, refreshing bool, now time.Time) (map[string]any, error) {
	c := s.oidcClients[client]
	if c == nil || !s.permittedScopes(client, strings.Fields(grant.Scope)) {
		return nil, ErrNotFound
	}
	signer := s.identitySigner
	idTTL, accessTTL := policyDuration(c.IDTokenTTL, 24*time.Hour), signer.ttl
	audiences := signer.audiences
	scope := grant.Scope
	claims := identityClaims{}
	if c.ClientType == "web" {
		idTTL, accessTTL = policyDuration(c.IDTokenTTL, 36*time.Hour), 5*time.Minute
		audiences = []string{signer.issuer + "/api/userinfo"}
	} else {
		extra := desktopBusinessScope
		if configured := c.Policy.ServiceScopes; configured != nil {
			extra = strings.Join(configured, " ")
		}
		if extra != "" {
			scope += " " + extra
		}
		if role != "" && role != "user" {
			claims.Role = &role
		}
	}
	accessTTL = policyDuration(c.Policy.AccessTTL, accessTTL)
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
	if c.Policy.Allows("refresh_token") {
		response["refresh_token"] = nextRefresh
	}
	return response, nil
}

func (s *Server) authenticateLoginClient(w http.ResponseWriter, r *http.Request, client string) bool {
	if c := s.oidcClients[client]; c == nil || c.RequireLoginCredential && !c.acceptsCredential(bearerTokenFromRequest(r)) {
		oauthError(w, 401, "invalid_client")
		return false
	}
	return true
}

func (s *Server) addClientMetadata(metadata map[string]any, issuer string) {
	var scopes, allowed []string
	if s.hasClientType("web") {
		metadata["session_status_endpoint"] = issuer + "/api/auth/session-status"
	}
	for _, id := range slices.Sorted(maps.Keys(s.oidcClients)) {
		c := s.oidcClients[id]
		for _, scope := range s.loginScopes(id) {
			if !slices.Contains(scopes, scope) {
				scopes = append(scopes, scope)
			}
		}
		for _, grant := range []string{"authorization_code", "refresh_token", config.TokenExchangeGrant} {
			if c.Policy.Allows(grant) && !slices.Contains(allowed, grant) {
				allowed = append(allowed, grant)
			}
		}
		if e := c.Policy.Exchange; e != nil && !slices.Contains(scopes, e.Scope) {
			scopes = append(scopes, e.Scope)
		}
	}
	metadata["grant_types_supported"] = allowed
	metadata["scopes_supported"] = scopes
}

func (s *Server) loginScopes(client string) []string {
	if configured := s.tokenPolicy(client).AllowedScopes; configured != nil {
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
