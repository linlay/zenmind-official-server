package auth

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/google/uuid"
)

// The Gateway authenticates the user's explicit action and resolves the ready Bot
// from its owner binding. The issuer independently resolves the live website session.
func (s *Server) botModelGrant(w http.ResponseWriter, r *http.Request) {
	if !s.authenticateBotGateway(w, r) {
		return
	}
	var input struct {
		GrantID     string `json:"grant_id"`
		RefreshHash string `json:"refresh_hash"`
		SID         string `json:"sid"`
		Subject     string `json:"sub"`
		BotID       string `json:"bot_id"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
	dec.DisallowUnknownFields()
	if dec.Decode(&input) != nil || dec.Decode(new(any)) != io.EOF || !oidcSessionHash.MatchString(input.SID) || input.Subject == "" {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	bot, err := uuid.Parse(input.BotID)
	if err != nil || bot == uuid.Nil || bot.String() != input.BotID {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if !s.oidcProviderReady(w) {
		return
	}
	now := s.now().UTC()
	user, err := s.store.FindUserBySession(r.Context(), input.SID, now)
	var owner string
	if err == nil {
		owner, err = s.jwtSubject(r.Context(), user.ID)
	}
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrDisabledUser) || (err == nil && owner != input.Subject) {
		oauthError(w, http.StatusForbidden, "invalid_grant")
		return
	}
	if err != nil {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	if input.GrantID != "" || input.RefreshHash != "" {
		if !canonicalBotUUID(input.GrantID) || !oidcSessionHash.MatchString(input.RefreshHash) {
			oauthError(w, 400, "invalid_request")
			return
		}
		store, ok := s.store.(botOfflineStore)
		if !ok {
			oauthError(w, 503, "temporarily_unavailable")
			return
		}
		if err := store.enrollBotGrant(r.Context(), botGrantKey{input.GrantID, input.BotID, owner}, user.ID, input.RefreshHash); err != nil {
			botGrantError(w, err)
			return
		}
	}
	s.issueBotAccess(w, input.BotID, owner, now)
}
