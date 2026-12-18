package auth

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestUserInfoResolvesBothOfficialSubjectFormats(t *testing.T) {
	store := newMemoryStore()
	user := User{ID: 6, Enabled: true, Email: "current@example.test", DisplayName: "Current Name", AvatarURL: "https://avatars.example.test/picture.png"}
	store.users[user.ID] = user
	store.users[7] = User{ID: 7}
	publicSubject, err := store.PublicSubjectForUser(t.Context(), user.ID)
	if err != nil {
		t.Fatal(err)
	}
	cfg := testDesktopJWTConfig(t)
	cfg.Audiences = []string{"other", "example-services"}
	cfg.ServiceAudience = "example-services"
	s := NewServer(store, ServerOptions{
		DesktopJWT: cfg,
		AvatarProxy: AvatarProxyConfig{
			Enabled: true, PublicOrigin: cfg.Issuer, AllowedOrigins: []string{"https://avatars.example.test"}, CacheDir: t.TempDir(),
		},
	})
	handler := s.Routes()
	now := time.Now()
	s.now = func() time.Time { return now }
	picture := cfg.Issuer + userInfoAvatarPath + avatarVersion(user)
	for _, tc := range []struct {
		name, subject, audience, scope string
		status                         int
	}{
		{"legacy", "user:6", "example-services", "profile market", http.StatusOK},
		{"numeric", "6", "example-services", "profile", http.StatusOK},
		{"public UUID", publicSubject, "example-services", "profile", http.StatusOK},
		{"unknown public UUID", "6db6f525-a3b8-46e8-b619-57ad5faee37b", "example-services", "profile", http.StatusForbidden},
		{"ambiguous ID", "06", "example-services", "profile", http.StatusUnauthorized},
		{"secondary audience", "6", "other", "profile", http.StatusUnauthorized},
		{"old audience", "6", "zenmind-services", "profile", http.StatusUnauthorized},
		{"market proxy", "6", "market", "market", http.StatusUnauthorized},
		{"missing profile scope", "6", "example-services", "market", http.StatusForbidden},
		{"inactive account", "7", "example-services", "profile", http.StatusForbidden},
		{"missing account", "8", "example-services", "profile", http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
				"iss": cfg.Issuer, "sub": tc.subject, "aud": tc.audience, "scope": tc.scope,
				"exp": now.Add(time.Minute).Unix(), "name": "Stale name", "email": "stale@example.test",
			})
			token.Header["kid"] = cfg.KeyID
			raw, err := token.SignedString(s.identitySigner.privateKey)
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodGet, "/api/userinfo", nil)
			req.Header.Set("Authorization", "Bearer "+raw)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.status || rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
			}
			if tc.status == http.StatusOK {
				var body map[string]string
				if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				if len(body) != 4 || body["sub"] != tc.subject || body["name"] != user.DisplayName || body["email"] != user.Email || body["picture"] != picture {
					t.Fatalf("unexpected userinfo response: %#v", body)
				}
			}
		})
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/userinfo", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous userinfo status = %d", rec.Code)
	}
}

func TestDesktopIssueUsesStablePublicSubjectWhenEnabled(t *testing.T) {
	store := newMemoryStore()
	if err := EnsureInitialAdmin(t.Context(), store, "admin@example.test", "password"); err != nil {
		t.Fatal(err)
	}
	cfg := testDesktopJWTConfig(t)
	cfg.UsePublicSubject = true
	handler := NewServer(store, ServerOptions{Login: testLogin, DesktopJWT: cfg}).Routes()
	login := func() *http.Cookie {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBufferString(`{"email":"admin@example.test","password":"password"}`))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("login status = %d: %s", rec.Code, rec.Body.String())
		}
		return rec.Result().Cookies()[0]
	}
	var subject string
	for _, cookie := range []*http.Cookie{login(), login()} {
		req := httptest.NewRequest(http.MethodPost, "/api/auth/desktop-sso/token", nil)
		req.AddCookie(cookie)
		req.Header.Set("X-CSRF-Token", csrfTokenForCookie(t, handler, cookie))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("token status = %d: %s", rec.Code, rec.Body.String())
		}
		var body struct {
			AccessToken string `json:"accessToken"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		claims := decodeTestJWTClaims(t, body.AccessToken)
		issued, _ := claims["sub"].(string)
		if claims["role"] != "admin" {
			t.Fatalf("administrator JWT role = %#v", claims["role"])
		}
		if !validPublicSubject(issued) || (subject != "" && issued != subject) {
			t.Fatalf("unstable or invalid public token subject %q", issued)
		}
		subject = issued
	}
}
