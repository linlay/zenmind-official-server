package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

func validPassword(p string) bool {
	if n := utf8.RuneCountInString(p); n < 9 || n > 128 {
		return false
	}
	classes := 0
	for _, match := range []func(rune) bool{unicode.IsUpper, unicode.IsLower, unicode.IsDigit, func(r rune) bool { return unicode.IsPunct(r) || (r < 128 && unicode.IsSymbol(r)) }} {
		if strings.IndexFunc(p, match) >= 0 {
			classes++
		}
	}
	return classes >= 2
}

const hashPrefix = "$argon2id$v=19$m=19456,t=2,p=1$"

// Bound simultaneous Argon2 allocations to about 76 MiB.
var argonSlots = make(chan struct{}, 4)

func derivePassword(password string, salt []byte) []byte {
	argonSlots <- struct{}{}
	defer func() { <-argonSlots }()
	return argon2.IDKey([]byte(password), salt, 2, 19456, 1, 32)
}

func hashPassword(password string) string {
	salt := make([]byte, 16)
	rand.Read(salt)
	return hashPrefix + base64.RawStdEncoding.EncodeToString(salt) + "$" + base64.RawStdEncoding.EncodeToString(derivePassword(password, salt))
}

func matchesPassword(hash, password string) bool {
	if strings.HasPrefix(hash, "$2") {
		return len(password) <= 72 && bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
	}
	salt, key, _ := strings.Cut(strings.TrimPrefix(hash, hashPrefix), "$")
	raw, _ := base64.RawStdEncoding.DecodeString(salt)
	expected, _ := base64.RawStdEncoding.DecodeString(key)
	// Also spend a derivation on unknown accounts.
	actual := derivePassword(password, raw)
	return strings.HasPrefix(hash, hashPrefix) && len(raw) == 16 && subtle.ConstantTimeCompare(actual, expected) == 1
}

func purposeHash(email, code, purpose string) string {
	if purpose == "" || purpose == "login" {
		return emailCodeHash(email, code)
	}
	return tokenHash("password:" + purpose + ":" + emailCodeHash(email, code))
}

type passwordRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	Current  string `json:"currentPassword"`
	Code     string `json:"code"`
}

func (s *Server) password(w http.ResponseWriter, r *http.Request) {
	if !s.requireValidOrigin(w, r) {
		return
	}
	op := r.PathValue("operation")
	switch op {
	case "set", "change":
		if !s.requireCSRF(w, r) {
			return
		}
	case "login", "register", "reset":
	default:
		http.NotFound(w, r)
		return
	}
	var req passwordRequest
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req) != nil {
		writeError(w, 400, "invalid_json", "Invalid request.")
		return
	}
	email := normalizeEmail(req.Email)
	if !validEmail(email) {
		writeError(w, 400, "invalid_email", "Invalid email.")
		return
	}
	now := s.now().UTC()
	if !s.rateLimiter.allow("password:ip:"+s.requestIP(r), s.loginPolicy.PasswordIP, now) ||
		!s.rateLimiter.allow("password:"+op+":"+email, s.loginPolicy.PasswordAddress, now) {
		writeError(w, 429, "rate_limited", "Too many attempts. Try again later.")
		return
	}
	ctx := r.Context()
	var id int64
	if op == "set" || op == "change" {
		session, err := s.currentUser(r)
		if err != nil || session.Role != "user" || normalizeEmail(session.Email) != email {
			writeError(w, 403, "unauthorized", "Login required.")
			return
		}
		id = session.ID
	}
	if op != "login" && !validPassword(req.Password) {
		writeError(w, 400, "weak_password", "Use 9–128 characters with at least two of uppercase, lowercase, digits and punctuation.")
		return
	}
	if op != "login" && op != "change" {
		code := strings.TrimSpace(req.Code)
		if !validEmailCode(code) || s.store.ConsumeEmailCode(ctx, email, purposeHash(email, code, op), now) != nil {
			writeError(w, 400, "invalid_code", "Invalid or expired verification code.")
			return
		}
	}
	u, err := s.store.FindPasswordUser(ctx, email)
	if err != nil && !errors.Is(err, ErrNotFound) && !errors.Is(err, errPasswordConflict) {
		writeError(w, 500, "server_error", "Unable to read account.")
		return
	}
	switch op {
	case "login", "change":
		password := req.Password
		if op == "change" {
			password = req.Current
		}
		if !matchesPassword(u.PasswordHash, password) || err != nil || (op == "change" && u.ID != id) {
			s.recordLogin(r, LoginLog{Email: email, AuthMethod: "password", LoginResult: "failure", FailureReason: "invalid_credentials"})
			writeError(w, 401, "invalid_credentials", "Email or password is incorrect.")
			return
		}
	case "register":
		if !errors.Is(err, ErrNotFound) {
			writeError(w, 409, "account_exists", "Use email code sign-in or reset your password.")
			return
		}
		u = User{Email: email}
	case "set", "reset":
		if err != nil || (op == "set" && (id != u.ID || u.PasswordHash != "")) {
			writeError(w, 409, "account_unavailable", "Unable to update this account.")
			return
		}
	}
	if op != "login" {
		u, err = s.store.SavePassword(ctx, u, hashPassword(req.Password))
		if err != nil {
			if errors.Is(err, errPasswordConflict) {
				writeError(w, 409, "account_unavailable", "Account changed. Please try again.")
				return
			}
			writeError(w, 500, "server_error", "Unable to save password.")
			return
		}
		if op != "register" {
			_ = s.mailer.SendPasswordChanged(ctx, email)
			if op == "reset" {
				writeJSON(w, 200, map[string]bool{"ok": true})
				return
			}
		}
	}
	s.finishPasswordLogin(w, r, u, now)
}

func (s *Server) finishPasswordLogin(w http.ResponseWriter, r *http.Request, u User, now time.Time) {
	ctx := r.Context()
	email := normalizeEmail(u.Email)
	token, _, expires, err := s.createSession(r, u.ID)
	if err != nil {
		writeError(w, 500, "server_error", "Unable to create session.")
		return
	}
	// A reset may have committed between checking the password and creating the session.
	current, err := s.store.FindPasswordUser(ctx, email)
	if err != nil || current.ID != u.ID || current.PasswordHash != u.PasswordHash {
		_ = s.store.RevokeSession(ctx, tokenHash(token))
		writeError(w, 401, "invalid_credentials", "Please sign in again.")
		return
	}
	_ = s.store.TouchLastLogin(ctx, u.ID, now)
	u.LastLoginAt = &now
	s.recordLogin(r, LoginLog{UserID: &u.ID, Email: email, DisplayName: u.DisplayName, AuthMethod: "password", LoginResult: "success"})
	http.SetCookie(w, s.sessionCookie(token, expires))
	public := s.publicUser(u)
	public["hasPassword"] = true
	writeJSON(w, 200, map[string]any{"user": public})
}
