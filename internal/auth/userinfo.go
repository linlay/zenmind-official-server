package auth

import (
	"context"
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

func (s *Server) requireUserInfoUser(w http.ResponseWriter, r *http.Request, avatar bool) (User, string, []string, bool) {
	w.Header().Set("Cache-Control", "no-store")
	signer := s.identitySigner
	if !signer.configured() || signer.serviceAudience == "" {
		writeError(w, http.StatusServiceUnavailable, "sso_jwt_not_configured", "Official sign-in is not configured.")
		return User{}, "", nil, false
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
		jwt.WithAudience(signer.serviceAudience, signer.issuer+"/api/userinfo"),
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
		return User{}, "", nil, false
	}
	scopes := strings.Fields(claims.Scope)
	if !slices.Contains(scopes, "profile") && (avatar || !slices.Contains(scopes, "openid")) {
		w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope", scope="profile"`)
		writeError(w, http.StatusForbidden, "insufficient_scope", "Profile scope required.")
		return User{}, "", nil, false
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
		return User{}, "", nil, false
	case err != nil:
		writeError(w, http.StatusInternalServerError, "server_error", "Unable to read account.")
		return User{}, "", nil, false
	}
	return user, claims.Subject, scopes, true
}

func (s *Server) userInfo(w http.ResponseWriter, r *http.Request) {
	user, subject, scopes, ok := s.requireUserInfoUser(w, r, false)
	if !ok {
		return
	}
	profile := map[string]any{"sub": subject}
	if slices.Contains(scopes, "profile") {
		profile["name"] = user.DisplayName
		profile["picture"] = s.avatarProxy.publicURLAt(user, userInfoAvatarPath)
	}
	if slices.Contains(scopes, "email") || !slices.Contains(scopes, "openid") {
		profile["email"] = user.Email
	}
	if slices.Contains(scopes, "email") {
		verified, err := s.store.VerifiedEmail(r.Context(), user.ID, user.Email)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "server_error", "Unable to verify email.")
			return
		}
		profile["email_verified"] = verified
	}
	writeJSON(w, http.StatusOK, profile)
}

func (s *Server) userInfoAvatar(w http.ResponseWriter, r *http.Request) {
	w.Header().Add("Vary", "Authorization")
	user, _, _, ok := s.requireUserInfoUser(w, r, true)
	if ok {
		s.avatarProxy.serve(w, r, user, r.PathValue("version"))
	}
}

// A profile email alone is not proof of ownership. Check the current address
// and the verified identity together, rejecting ambiguous legacy accounts.
func (s *MySQLStore) VerifiedEmail(ctx context.Context, userID int64, email string) (bool, error) {
	email = normalizeEmail(email)
	if !validEmail(email) {
		return false, nil
	}
	var verified bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM auth_user u JOIN auth_identity i ON i.USER_ID_=u.ID_
		WHERE u.ID_=? AND u.ENABLED_=1 AND BINARY LOWER(TRIM(u.EMAIL_))=BINARY ?
		AND i.EMAIL_VERIFIED_=1 AND BINARY LOWER(TRIM(i.EMAIL_))=BINARY ?
		AND NOT EXISTS (SELECT 1 FROM auth_user other WHERE other.EMAIL_=u.EMAIL_ AND other.ID_<>u.ID_)
	)`, userID, email, email).Scan(&verified)
	return verified, err
}
