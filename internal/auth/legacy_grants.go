package auth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// Compatibility only. New clients never pass a resource ID to the issuer.
type legacyAccessClaims struct {
	Binding string `json:"bot_id,omitempty"`
}

func (s *Server) registerLegacyGrantRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/auth/bot-model-grant", s.legacyGrant)
	mux.HandleFunc("POST /api/auth/bot-model-grant/{action}", s.legacyGrant)
	mux.HandleFunc("POST /api/auth/bot-model-token", s.issueLegacyServiceToken)
}

func (s *Server) legacyGrant(w http.ResponseWriter, r *http.Request) {
	if !s.authenticateOfflineClient(w, r) {
		return
	}
	var in struct {
		GrantID     string `json:"grant_id"`
		Subject     string `json:"sub"`
		Binding     string `json:"bot_id"`
		SID         string `json:"sid"`
		RefreshHash string `json:"refresh_hash"`
		Current     string `json:"refresh_token"`
		Next        string `json:"next_refresh_token"`
	}
	if !decodeGrantRequest(w, r, &in) || !canonicalGrantID(in.Binding) || in.Binding == in.GrantID {
		oauthError(w, 400, "invalid_request")
		return
	}
	k := offlineGrantKey{GrantID: in.GrantID, Subject: in.Subject, legacyBinding: in.Binding, maxAge: s.grantKey("", "").maxAge}
	switch r.PathValue("action") {
	case "":
		s.enrollOfflineGrant(w, r, k, in.SID, in.RefreshHash)
	case "refresh":
		s.rotateOfflineGrant(w, r, k, in.Current, in.Next)
	case "revoke", "status":
		s.manageOfflineGrant(w, r, k)
	default:
		http.NotFound(w, r)
	}
}

func LoadLegacyServiceToken(file string) (string, error) {
	if file == "" {
		return "", nil
	}
	token, err := readOIDCServiceToken(file)
	if err != nil {
		return "", fmt.Errorf("legacy service credential: %w", err)
	}
	return token, nil
}

func (s *Server) issueLegacyServiceToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.legacyServiceToken == "" {
		http.NotFound(w, r)
		return
	}
	if subtle.ConstantTimeCompare([]byte(bearerTokenFromRequest(r)), []byte(s.legacyServiceToken)) != 1 {
		oauthError(w, http.StatusUnauthorized, "invalid_client")
		return
	}
	var input struct {
		Subject string `json:"sub"`
		Binding string `json:"bot_id"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
	dec.DisallowUnknownFields()
	if dec.Decode(&input) != nil || dec.Decode(new(any)) != io.EOF || input.Subject == "" {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if !canonicalGrantID(input.Binding) {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if !s.identitySigner.configured() || s.identitySigner.serviceAudience == "" {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	// Only the dedicated legacy credential authorizes direct subject lookup.
	user, err := s.legacyServiceSubject(r.Context(), input.Subject)
	switch {
	case errors.Is(err, ErrNotFound), errors.Is(err, ErrDisabledUser):
		oauthError(w, http.StatusForbidden, "account_unavailable")
		return
	case err != nil:
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	case !user.Enabled:
		oauthError(w, http.StatusForbidden, "account_unavailable")
		return
	}
	s.issueOfflineAccess(w, offlineGrantKey{Subject: input.Subject, legacyBinding: input.Binding})
}

func (s *Server) legacyServiceSubject(ctx context.Context, subject string) (User, error) {
	if validPublicSubject(subject) {
		return s.store.FindUserByPublicSubject(ctx, subject)
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(subject, "user:"), 10, 64)
	if err != nil || id <= 0 || legacyJWTSubject(id) != subject {
		return User{}, ErrNotFound
	}
	return s.store.FindUserByID(ctx, id)
}
