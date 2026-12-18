package auth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMobileEmailTokenWithDesktopOIDC(t *testing.T) {
	mailer := &fakeMailer{}
	cfg := testDesktopJWTConfig(t)
	cfg.UsePublicSubject = true
	h := NewServer(newMemoryStore(), ServerOptions{
		Login:       testLogin,
		OIDCClients: map[string]*OIDCClient{"native": fixtureClient("native", "native")},
		DesktopJWT:  cfg,
		Mailer:      mailer,
	}).Routes()

	post := func(path, body string, cookie *http.Cookie, csrf string, want int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		t.Logf("POST %s -> %d", path, rec.Code)
		if rec.Code != want {
			t.Fatalf("POST %s returned %d, want %d", path, rec.Code, want)
		}
		return rec
	}
	post("/api/auth/email-code/start", `{"email":"mobile@example.test"}`, nil, "", http.StatusOK)
	login := post("/api/auth/email-code/verify", `{"email":"mobile@example.test","code":"`+mailer.code+`"}`, nil, "", http.StatusOK)
	cookies := login.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatal("expected one login session")
	}
	cookie := cookies[0]
	csrf := csrfTokenForCookie(t, h, cookie)
	const path = "/api/auth/desktop-sso/token"
	token := post(path, "{}", cookie, csrf, http.StatusOK)
	var result struct{ AccessToken, TokenType string }
	if err := json.Unmarshal(token.Body.Bytes(), &result); err != nil || result.AccessToken == "" || result.TokenType != "Bearer" {
		t.Fatal("missing bearer token")
	}
	req := httptest.NewRequest(http.MethodGet, "/api/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+result.AccessToken)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var profile struct{ Email, Sub string }
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &profile) != nil || profile.Email != "mobile@example.test" || !validPublicSubject(profile.Sub) {
		t.Fatalf("unexpected userinfo response (HTTP %d)", rec.Code)
	}
	post(path, "{}", nil, "", http.StatusUnauthorized)
	post(path, "{}", cookie, "", http.StatusForbidden)
	post("/api/auth/desktop-sso/session", "{}", cookie, csrf, http.StatusNotFound)
}
