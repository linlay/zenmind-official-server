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
	"time"

	"github.com/google/uuid"
)

func LoadBotModelToken(file string) (string, error) {
	if file == "" {
		return "", nil
	}
	token, err := readOIDCServiceToken(file)
	if err != nil {
		return "", fmt.Errorf("Bot model service credential: %w", err)
	}
	return token, nil
}

func (s *Server) issueBotModelToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.botModelToken == "" {
		http.NotFound(w, r)
		return
	}
	if subtle.ConstantTimeCompare([]byte(bearerTokenFromRequest(r)), []byte(s.botModelToken)) != 1 {
		oauthError(w, http.StatusUnauthorized, "invalid_client")
		return
	}
	var input struct {
		Subject string `json:"sub"`
		BotID   string `json:"bot_id"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
	dec.DisallowUnknownFields()
	if dec.Decode(&input) != nil || dec.Decode(new(any)) != io.EOF || input.Subject == "" {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	bot, err := uuid.Parse(input.BotID)
	if err != nil || bot == uuid.Nil || bot.String() != input.BotID {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if !s.desktopJWTSigner.configured() || s.desktopJWTSigner.serviceAudience == "" {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	// The authenticated Gateway looks up the Bot's binding. The issuer verifies
	// the account and keeps the same subject used for its existing Hub quota.
	user, err := s.findBotModelOwner(r.Context(), input.Subject)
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
	const ttl = 5 * time.Minute
	access, err := s.desktopJWTSigner.issueWithPolicy(identityClaims{BotID: input.BotID}, input.Subject,
		s.now().UTC(), []string{s.desktopJWTSigner.serviceAudience}, "models:invoke", ttl)
	if err != nil {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"access_token": access.Token, "token_type": "Bearer", "scope": access.Scope, "expires_in": int(ttl / time.Second)})
}

func (s *Server) findBotModelOwner(ctx context.Context, subject string) (User, error) {
	if validPublicSubject(subject) {
		return s.store.FindUserByPublicSubject(ctx, subject)
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(subject, "user:"), 10, 64)
	if err != nil || id <= 0 || legacyJWTSubject(id) != subject {
		return User{}, ErrNotFound
	}
	return s.store.FindUserByID(ctx, id)
}
