package auth

import (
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
	cfg := testDesktopJWTConfig(t)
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
		{"legacy", "user:6", "zenmind-services", "profile market", http.StatusOK},
		{"numeric", "6", "zenmind-services", "profile", http.StatusOK},
		{"ambiguous ID", "06", "zenmind-services", "profile", http.StatusUnauthorized},
		{"market proxy", "6", "market", "market", http.StatusUnauthorized},
		{"missing profile scope", "6", "zenmind-services", "market", http.StatusForbidden},
		{"inactive account", "7", "zenmind-services", "profile", http.StatusForbidden},
		{"missing account", "8", "zenmind-services", "profile", http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
				"iss": cfg.Issuer, "sub": tc.subject, "aud": tc.audience, "scope": tc.scope,
				"exp": now.Add(time.Minute).Unix(), "name": "Stale name", "email": "stale@example.test",
			})
			token.Header["kid"] = cfg.KeyID
			raw, err := token.SignedString(s.desktopJWTSigner.privateKey)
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
