package auth

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

const userInfoAvatarPath = "/api/userinfo/avatar/"

type userInfoClaims struct {
	Scope string `json:"scope"`
	jwt.RegisteredClaims
}

func (s *Server) requireUserInfoUser(w http.ResponseWriter, r *http.Request) (User, string, bool) {
	w.Header().Set("Cache-Control", "no-store")
	signer := s.desktopJWTSigner
	if !signer.configured() {
		writeError(w, http.StatusServiceUnavailable, "sso_jwt_not_configured", "Official sign-in is not configured.")
		return User{}, "", false
	}
	var claims userInfoClaims
	_, err := jwt.ParseWithClaims(bearerTokenFromRequest(r), &claims, func(token *jwt.Token) (any, error) {
		if token.Header["kid"] != signer.keyID {
			return nil, ErrNotFound
		}
		return &signer.privateKey.PublicKey, nil
	},
		jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg()}),
		jwt.WithIssuer(signer.issuer),
		jwt.WithAudience("zenmind-services"),
		jwt.WithExpirationRequired(),
		jwt.WithTimeFunc(s.now),
	)
	// Resolve UUID subjects by their persisted mapping and accept both legacy forms.
	isPublicSubject := validPublicSubject(claims.Subject)
	numericSubject := strings.TrimPrefix(claims.Subject, "user:")
	userID, parseErr := strconv.ParseInt(numericSubject, 10, 64)
	validLegacySubject := parseErr == nil && userID > 0 && strconv.FormatInt(userID, 10) == numericSubject
	if err != nil || (!isPublicSubject && !validLegacySubject) {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeError(w, http.StatusUnauthorized, "unauthorized", "A valid official identity token is required.")
		return User{}, "", false
	}
	if !slices.Contains(strings.Fields(claims.Scope), "profile") {
		w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope", scope="profile"`)
		writeError(w, http.StatusForbidden, "insufficient_scope", "Profile scope required.")
		return User{}, "", false
	}
	var user User
	if isPublicSubject {
		user, err = s.store.FindUserByPublicSubject(r.Context(), claims.Subject)
	} else {
		user, err = s.store.FindUserByID(r.Context(), userID)
	}
	switch {
	case errors.Is(err, ErrNotFound), errors.Is(err, ErrDisabledUser):
		writeError(w, http.StatusForbidden, "account_unavailable", "This account is unavailable.")
		return User{}, "", false
	case err != nil:
		writeError(w, http.StatusInternalServerError, "server_error", "Unable to read account.")
		return User{}, "", false
	}
	return user, claims.Subject, true
}

func (s *Server) userInfo(w http.ResponseWriter, r *http.Request) {
	user, subject, ok := s.requireUserInfoUser(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"sub":     subject,
		"name":    user.DisplayName,
		"email":   user.Email,
		"picture": s.avatarProxy.publicURLAt(user, userInfoAvatarPath),
	})
}

func (s *Server) userInfoAvatar(w http.ResponseWriter, r *http.Request) {
	w.Header().Add("Vary", "Authorization")
	user, _, ok := s.requireUserInfoUser(w, r)
	if ok {
		s.avatarProxy.serve(w, r, user, r.PathValue("version"))
	}
}
