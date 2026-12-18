package auth

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/linlay/zenmind-official-server/internal/config"
	"github.com/linlay/zenmind-official-server/internal/release"
)

var testLimit = config.RateLimit{Requests: 20, Window: time.Minute}
var testLogin = config.LoginPolicy{
	EmailCodeTTL: 7 * time.Minute, OAuthStateTTL: 3 * time.Minute,
	AdminLogin: testLimit, EmailSendAddress: testLimit, EmailSendIP: testLimit,
	EmailVerify: testLimit, PasswordIP: testLimit, PasswordAddress: testLimit,
	GoogleStart: testLimit, WebAuthorize: testLimit,
}

func TestEnsureInitialAdminIsIdempotent(t *testing.T) {
	store := newMemoryStore()
	ctx := context.Background()

	if err := EnsureInitialAdmin(ctx, store, "Admin@ZenMind.cc", "secret-one"); err != nil {
		t.Fatalf("first admin init failed: %v", err)
	}
	if err := EnsureInitialAdmin(ctx, store, "admin@zenmind.cc", "secret-two"); err != nil {
		t.Fatalf("second admin init failed: %v", err)
	}

	user, err := store.FindLocalUserByEmail(ctx, "admin@zenmind.cc")
	if err != nil {
		t.Fatalf("admin not found: %v", err)
	}
	if user.ID != 1 || user.Role != "admin" || !user.Enabled {
		t.Fatalf("unexpected admin: %#v", user)
	}
}

func TestLoginMeAndLogout(t *testing.T) {
	handler, store := testHandler(t)
	_ = store

	loginBody := bytes.NewBufferString(`{"email":"admin@zenmind.cc","password":"correct-password"}`)
	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", loginBody)
	loginRec := httptest.NewRecorder()
	handler.ServeHTTP(loginRec, loginReq)

	if loginRec.Code != http.StatusOK {
		t.Fatalf("login status = %d body = %s", loginRec.Code, loginRec.Body.String())
	}
	cookies := loginRec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "test_session" || !cookies[0].HttpOnly {
		t.Fatalf("unexpected login cookies: %#v", cookies)
	}

	meReq := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	meReq.AddCookie(cookies[0])
	meRec := httptest.NewRecorder()
	handler.ServeHTTP(meRec, meReq)

	if meRec.Code != http.StatusOK {
		t.Fatalf("me status = %d body = %s", meRec.Code, meRec.Body.String())
	}
	var me map[string]map[string]any
	if err := json.NewDecoder(meRec.Body).Decode(&me); err != nil {
		t.Fatalf("decode me: %v", err)
	}
	if me["user"]["email"] != "admin@zenmind.cc" {
		t.Fatalf("unexpected me response: %#v", me)
	}

	logoutReq := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	logoutReq.AddCookie(cookies[0])
	logoutReq.Header.Set("X-CSRF-Token", csrfTokenForCookie(t, handler, cookies[0]))
	logoutRec := httptest.NewRecorder()
	handler.ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusOK {
		t.Fatalf("logout status = %d body = %s", logoutRec.Code, logoutRec.Body.String())
	}

	meAfterLogoutReq := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	meAfterLogoutReq.AddCookie(cookies[0])
	meAfterLogoutRec := httptest.NewRecorder()
	handler.ServeHTTP(meAfterLogoutRec, meAfterLogoutReq)
	if meAfterLogoutRec.Code != http.StatusUnauthorized {
		t.Fatalf("me after logout status = %d body = %s", meAfterLogoutRec.Code, meAfterLogoutRec.Body.String())
	}
}

func TestLoginRejectsBadPassword(t *testing.T) {
	handler, _ := testHandler(t)

	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBufferString(`{"email":"admin@zenmind.cc","password":"wrong"}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Fatalf("bad password set cookies: %#v", rec.Result().Cookies())
	}
}

func TestMeWithoutSessionIsUnauthorized(t *testing.T) {
	handler, _ := testHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
}

func TestEmailCodeStartSendsCode(t *testing.T) {
	handler, store, mailer := testHandlerWithMailer(t)

	req := httptest.NewRequest(http.MethodPost, "/api/auth/email-code/start", bytes.NewBufferString(`{"email":"New@Example.com"}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if mailer.to != "new@example.com" || !validEmailCode(mailer.code) {
		t.Fatalf("unexpected email delivery: %#v", mailer)
	}
	if len(store.codes) != 1 || store.codes[0].email != "new@example.com" {
		t.Fatalf("unexpected stored codes: %#v", store.codes)
	}
}

func TestCustomLoginPolicy(t *testing.T) {
	now := time.Now().UTC()
	store, mailer := newMemoryStore(), &fakeMailer{}
	login := testLogin
	login.EmailSendAddress = config.RateLimit{Requests: 1, Window: 45 * time.Minute}
	server := NewServer(store, ServerOptions{Login: login, Mailer: mailer})
	server.now = func() time.Time { return now }
	handler := server.Routes()
	send := func(want int) {
		t.Helper()
		req := httptest.NewRequest("POST", "/api/auth/email-code/start", strings.NewReader(`{"email":"mail@example.test"}`))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("got %d, want %d", rec.Code, want)
		}
	}
	send(http.StatusOK)
	if len(store.codes) != 1 || store.codes[0].expiresAt.Sub(now) != login.EmailCodeTTL || mailer.ttl != login.EmailCodeTTL {
		t.Fatal("stored and mailed verification lifetimes must both follow the login policy")
	}
	cookie := server.oauthStateCookie("state")
	if cookie.Expires.Sub(now) != login.OAuthStateTTL || cookie.MaxAge != int(login.OAuthStateTTL.Seconds()) {
		t.Fatal("OAuth cookie lifetime did not follow policy")
	}
	now = now.Add(44 * time.Minute)
	send(http.StatusTooManyRequests)
	now = now.Add(time.Minute)
	send(http.StatusOK)
}

func TestEmailCodeVerifyCreatesSessionAndConsumesCode(t *testing.T) {
	handler, store, mailer := testHandlerWithMailer(t)

	startReq := httptest.NewRequest(http.MethodPost, "/api/auth/email-code/start", bytes.NewBufferString(`{"email":"new@example.com"}`))
	startRec := httptest.NewRecorder()
	handler.ServeHTTP(startRec, startReq)
	if startRec.Code != http.StatusOK {
		t.Fatalf("start status = %d body = %s", startRec.Code, startRec.Body.String())
	}

	verifyReq := httptest.NewRequest(http.MethodPost, "/api/auth/email-code/verify", bytes.NewBufferString(`{"email":"new@example.com","code":"`+mailer.code+`"}`))
	verifyRec := httptest.NewRecorder()
	handler.ServeHTTP(verifyRec, verifyReq)
	if verifyRec.Code != http.StatusOK {
		t.Fatalf("verify status = %d body = %s", verifyRec.Code, verifyRec.Body.String())
	}
	cookies := verifyRec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "test_session" {
		t.Fatalf("unexpected verify cookies: %#v", cookies)
	}
	if len(store.email) != 1 {
		t.Fatalf("expected email-code user, got %#v", store.email)
	}

	reuseReq := httptest.NewRequest(http.MethodPost, "/api/auth/email-code/verify", bytes.NewBufferString(`{"email":"new@example.com","code":"`+mailer.code+`"}`))
	reuseRec := httptest.NewRecorder()
	handler.ServeHTTP(reuseRec, reuseReq)
	if reuseRec.Code != http.StatusUnauthorized {
		t.Fatalf("reuse status = %d body = %s", reuseRec.Code, reuseRec.Body.String())
	}
}

func TestEmailCodeLoginPreservesProfileInMeAndSSO(t *testing.T) {
	for _, tc := range []struct {
		name, existing, want string
		newUser              bool
	}{
		{name: "new user", want: "same@example.com", newUser: true},
		{name: "existing SSO name", existing: "x xie", want: "x xie"},
		{name: "empty name", want: "same@example.com"},
		{name: "whitespace name", existing: "   ", want: "same@example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler, store, _ := testHandlerWithMailer(t)
			var originalID int64
			if !tc.newUser {
				user, err := store.UpsertGoogleUser(context.Background(), GoogleIdentity{Subject: "same-subject", Email: "same@example.com", EmailVerified: true, Name: tc.existing, Picture: ""}, "")
				if err != nil {
					t.Fatal(err)
				}
				user.DisplayName = tc.existing
				store.users[user.ID] = user
				originalID = user.ID
			}
			// Includes first-time identity linking and repeated email logins.
			for i := 0; i < 2; i++ {
				// Bypass the endpoint send cooldown; verification still uses a real stored code.
				code := "123456"
				if err := store.SaveEmailCode(context.Background(), "same@example.com", emailCodeHash("same@example.com", code), time.Now().Add(time.Minute)); err != nil {
					t.Fatal(err)
				}
				req := httptest.NewRequest(http.MethodPost, "/api/auth/email-code/verify", bytes.NewBufferString(`{"email":"same@example.com","code":"`+code+`"}`))
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Fatalf("verify: %d %s", rec.Code, rec.Body.String())
				}
				cookies := rec.Result().Cookies()
				if len(cookies) == 0 {
					t.Fatal("missing session cookie")
				}
				cookie := cookies[0]
				meReq := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
				meReq.AddCookie(cookie)
				meRec := httptest.NewRecorder()
				handler.ServeHTTP(meRec, meReq)
				var me struct {
					User User `json:"user"`
				}
				if meRec.Code != http.StatusOK {
					t.Fatalf("me: %d %s", meRec.Code, meRec.Body.String())
				}
				if err := json.Unmarshal(meRec.Body.Bytes(), &me); err != nil {
					t.Fatal(err)
				}
				if me.User.DisplayName != tc.want {
					t.Fatalf("me name = %q, want %q", me.User.DisplayName, tc.want)
				}
				if originalID == 0 {
					originalID = me.User.ID
				}
				if me.User.ID != originalID {
					t.Fatalf("identity changed: %d != %d", me.User.ID, originalID)
				}
				tokenReq := httptest.NewRequest(http.MethodPost, "/api/auth/desktop-sso/token", nil)
				tokenReq.AddCookie(cookie)
				tokenReq.Header.Set("X-CSRF-Token", csrfTokenForCookie(t, handler, cookie))
				tokenRec := httptest.NewRecorder()
				handler.ServeHTTP(tokenRec, tokenReq)
				if tokenRec.Code != http.StatusOK {
					t.Fatalf("sso: %d %s", tokenRec.Code, tokenRec.Body.String())
				}
				var response struct {
					User        User   `json:"user"`
					AccessToken string `json:"accessToken"`
				}
				if err := json.Unmarshal(tokenRec.Body.Bytes(), &response); err != nil {
					t.Fatal(err)
				}
				if response.User.DisplayName != tc.want {
					t.Fatal("SSO name differs from me")
				}
				if _, present := decodeTestJWTClaims(t, response.AccessToken)["name"]; present {
					t.Fatal("desktop JWT contains the display name")
				}
			}
		})
	}
}

func TestEmailCodeRejectsInvalidEmail(t *testing.T) {
	handler, _, _ := testHandlerWithMailer(t)

	req := httptest.NewRequest(http.MethodPost, "/api/auth/email-code/start", bytes.NewBufferString(`{"email":"not-email"}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
}

func TestVerifiedEmailLinksGoogleAndEmailCodeIdentity(t *testing.T) {
	store := newMemoryStore()
	emailUser, err := store.UpsertEmailCodeUser(context.Background(), "same@example.com", "")
	if err != nil {
		t.Fatalf("upsert email user: %v", err)
	}
	googleUser, err := store.UpsertGoogleUser(context.Background(), GoogleIdentity{
		Subject:       "google-same-subject",
		Email:         "Same@Example.com",
		EmailVerified: true,
		Name:          "Same User",
	}, "")
	if err != nil {
		t.Fatalf("upsert google user: %v", err)
	}
	if googleUser.ID != emailUser.ID || len(store.users) != 1 {
		t.Fatalf("verified identities were not linked: email=%#v google=%#v users=%#v", emailUser, googleUser, store.users)
	}
}

func TestGoogleIdentityRejectsUnverifiedEmail(t *testing.T) {
	store := newMemoryStore()
	if _, err := store.UpsertGoogleUser(context.Background(), GoogleIdentity{
		Subject: "unverified-subject",
		Email:   "unverified@example.com",
	}, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unverified Google identity error = %v, want ErrNotFound", err)
	}
}

func TestDownloadStatsAndEvent(t *testing.T) {
	handler, store := testHandler(t)

	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/downloads/events", bytes.NewBufferString(`{"installerKey":"mac","version":"0.2.4"}`))
		req.Header.Set("X-Forwarded-For", "203.0.113.8, 10.0.0.2")
		req.Header.Set("X-Real-IP", "198.51.100.7")
		req.Header.Set("User-Agent", "Mozilla/5.0 ZenMind Test")
		req.Header.Set("Referer", "https://zenmind.cc/download")
		req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("event status = %d body = %s", rec.Code, rec.Body.String())
		}
	}

	statsReq := httptest.NewRequest(http.MethodGet, "/api/downloads/stats", nil)
	statsRec := httptest.NewRecorder()
	handler.ServeHTTP(statsRec, statsReq)
	if statsRec.Code != http.StatusOK {
		t.Fatalf("stats status = %d body = %s", statsRec.Code, statsRec.Body.String())
	}
	var body struct {
		Totals map[string]int64 `json:"totals"`
	}
	if err := json.NewDecoder(statsRec.Body).Decode(&body); err != nil {
		t.Fatalf("decode stats: %v", err)
	}
	if body.Totals["mac"] != 2 || body.Totals["windows"] != 0 {
		t.Fatalf("unexpected totals: %#v", body.Totals)
	}

	store.mu.Lock()
	if len(store.events) != 2 {
		t.Fatalf("expected 2 download events, got %d", len(store.events))
	}
	event := store.events[0]
	if event.InstallerKey != "mac" || event.Version != "0.2.4" {
		t.Fatalf("unexpected download event: installerKey=%q version=%q", event.InstallerKey, event.Version)
	}
	if event.ClientIP != "203.0.113.8" {
		t.Fatalf("expected real client IP to be recorded, got %q", event.ClientIP)
	}
	if event.XForwardedFor != "203.0.113.8, 10.0.0.2" || event.XRealIP != "198.51.100.7" {
		t.Fatalf("unexpected proxy headers: %#v", event)
	}
	if event.UserAgent != "Mozilla/5.0 ZenMind Test" || event.Referer != "https://zenmind.cc/download" || event.AcceptLanguage != "zh-CN,zh;q=0.9" {
		t.Fatalf("unexpected request metadata: %#v", event)
	}
	store.mu.Unlock()
}

func TestRequestIPParsesRealClientIP(t *testing.T) {
	tests := []struct {
		name       string
		xff        string
		xRealIP    string
		remoteAddr string
		want       string
	}{
		{
			name:       "forwarded for leftmost valid IPv4",
			xff:        "203.0.113.8, 10.0.0.2",
			xRealIP:    "198.51.100.7",
			remoteAddr: "192.0.2.1:1234",
			want:       "203.0.113.8",
		},
		{
			name:       "forwarded for skips invalid and accepts IPv6",
			xff:        "not-an-ip, 2001:db8::1",
			remoteAddr: "192.0.2.1:1234",
			want:       "2001:db8::1",
		},
		{
			name:       "forwarded port value is rejected",
			xff:        "203.0.113.8:443",
			xRealIP:    "198.51.100.7",
			remoteAddr: "192.0.2.1:1234",
			want:       "198.51.100.7",
		},
		{
			name:       "x real ip fallback",
			xRealIP:    "2001:db8::2",
			remoteAddr: "192.0.2.1:1234",
			want:       "2001:db8::2",
		},
		{
			name:       "remote addr strips IPv4 port",
			remoteAddr: "192.0.2.44:4567",
			want:       "192.0.2.44",
		},
		{
			name:       "remote addr strips IPv6 port",
			remoteAddr: "[2001:db8::3]:4567",
			want:       "2001:db8::3",
		},
		{
			name:       "invalid values return empty",
			xff:        "bad",
			xRealIP:    "198.51.100.7:443",
			remoteAddr: "also-bad",
			want:       "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = tt.remoteAddr
			if tt.xff != "" {
				req.Header.Set("X-Forwarded-For", tt.xff)
			}
			if tt.xRealIP != "" {
				req.Header.Set("X-Real-IP", tt.xRealIP)
			}
			server := NewServer(newMemoryStore(), ServerOptions{TrustedProxyCIDRs: []string{"192.0.2.0/24"}})
			if got := server.requestIP(req); got != tt.want {
				t.Fatalf("requestIP() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestDownloadEventRejectsUnknownInstaller(t *testing.T) {
	handler, _ := testHandler(t)

	req := httptest.NewRequest(http.MethodPost, "/api/downloads/events", bytes.NewBufferString(`{"installerKey":"linux"}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
}

func TestInstallersReturnsCatalogEntries(t *testing.T) {
	server := NewServer(newMemoryStore(), ServerOptions{
		Login:   testLogin,
		Release: testRelease,
		InstallerCatalog: staticInstallerCatalog{
			installers: []release.Installer{
				{
					Key:       "windows",
					Available: true,
					Version:   "0.2.4",
					Href:      "/install/releases/desktop/0.2.4/ZenMind-0.2.4-x64.exe",
					FileName:  "ZenMind-0.2.4-x64.exe",
					SizeBytes: 123,
					SHA256:    "abc123",
					UpdatedAt: time.Date(2026, 6, 13, 1, 2, 3, 0, time.UTC),
				},
				{
					Key:       "linux",
					Available: true,
					Version:   "0.2.4",
					Href:      "/install/releases/desktop/0.2.4/ZenMind-linux.AppImage",
					FileName:  "ZenMind-linux.AppImage",
					UpdatedAt: time.Date(2026, 6, 13, 1, 2, 3, 0, time.UTC),
				},
			},
		},
	})

	req := httptest.NewRequest(http.MethodGet, "/api/installers", nil)
	rec := httptest.NewRecorder()
	server.Routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}

	var body struct {
		Installers []release.Installer `json:"installers"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode installers: %v", err)
	}
	if len(body.Installers) != 1 || body.Installers[0].Key != "windows" || body.Installers[0].Version != "0.2.4" {
		t.Fatalf("unexpected installers: %#v", body.Installers)
	}
}

func TestInstallersReturnsServiceUnavailableWhenCatalogFails(t *testing.T) {
	server := NewServer(newMemoryStore(), ServerOptions{InstallerCatalog: failingInstallerCatalog{}})

	req := httptest.NewRequest(http.MethodGet, "/api/installers", nil)
	rec := httptest.NewRecorder()
	server.Routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
}

func TestGoogleStartRedirectsWithServerSideStateAndPKCE(t *testing.T) {
	handler, store := testHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/api/auth/google/start?return_to=%2Fprofile", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	location := rec.Header().Get("Location")
	parsed, err := url.Parse(location)
	if err != nil {
		t.Fatalf("parse location: %v", err)
	}
	if parsed.Scheme != "https" || parsed.Host != "accounts.example.test" || parsed.Path != "/auth" {
		t.Fatalf("unexpected location %q", location)
	}
	state := parsed.Query().Get("state")
	if state == "" || parsed.Query().Get("nonce") == "" || parsed.Query().Get("code_challenge") == "" {
		t.Fatalf("missing state, nonce, or PKCE challenge in %q", location)
	}
	if parsed.Query().Get("code_challenge_method") != "" {
		t.Fatalf("fake provider should encode the PKCE challenge supplied by the server")
	}
	record, ok := store.oauth[tokenHash(state)]
	if !ok || record.request.ReturnTo != "/profile" || record.request.Nonce == "" || record.request.CodeVerifier == "" {
		t.Fatalf("unexpected server-side OAuth request: %#v", record)
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Fatalf("OAuth state must not be stored in a browser cookie: %#v", rec.Result().Cookies())
	}
}

func TestGoogleCallbackRejectsStateMismatch(t *testing.T) {
	handler, _ := testHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/api/auth/google/callback?state=actual&code=test-code", nil)
	req.AddCookie(&http.Cookie{Name: "test_session_oauth_state", Value: "expected"})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Location") != "http://localhost:5173/login?error=invalid_state" {
		t.Fatalf("unexpected failure redirect %q", rec.Header().Get("Location"))
	}
}

func TestGoogleCallbackCreatesSession(t *testing.T) {
	handler, store := testHandler(t)

	startReq := httptest.NewRequest(http.MethodGet, "/api/auth/google/start?return_to=%2Fprofile", nil)
	startRec := httptest.NewRecorder()
	handler.ServeHTTP(startRec, startReq)
	state := googleStateFromRedirect(t, startRec)
	req := httptest.NewRequest(http.MethodGet, "/api/auth/google/callback?state="+url.QueryEscape(state)+"&code=test-code", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Location") != "/profile" {
		t.Fatalf("unexpected success redirect %q", rec.Header().Get("Location"))
	}

	var sessionCookie *http.Cookie
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == "test_session" && cookie.Value != "" {
			sessionCookie = cookie
			break
		}
	}
	if sessionCookie == nil {
		t.Fatalf("missing session cookie: %#v", rec.Result().Cookies())
	}

	meReq := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	meReq.AddCookie(sessionCookie)
	meRec := httptest.NewRecorder()
	handler.ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusOK {
		t.Fatalf("me status = %d body = %s", meRec.Code, meRec.Body.String())
	}

	if len(store.google) != 1 {
		t.Fatalf("expected one google user, got %#v", store.google)
	}
}

func TestAuthentikSSOSessionRejectsMissingIdentity(t *testing.T) {
	handler, _ := testHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/api/auth/sso/session?rd=/profile", nil)
	req.Header.Set("X-ZenMind-SSO-Bridge-Token", "test-sso-bridge-token")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Location") != "http://localhost:5173/login?error=sso_missing_identity" {
		t.Fatalf("unexpected failure redirect %q", rec.Header().Get("Location"))
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Fatalf("missing identity set cookies: %#v", rec.Result().Cookies())
	}
}

func TestAuthentikSSOSessionRejectsUntrustedBridge(t *testing.T) {
	handler, _ := testHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/api/auth/sso/session?rd=/profile", nil)
	req.Header.Set("X-Authentik-Uid", "spoofed-subject")
	req.Header.Set("X-Authentik-Email", "spoofed@example.com")
	req.Header.Set("X-Authentik-Name", "Spoofed User")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Location") != "http://localhost:5173/login?error=sso_untrusted_bridge" {
		t.Fatalf("unexpected failure redirect %q", rec.Header().Get("Location"))
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Fatalf("untrusted bridge set cookies: %#v", rec.Result().Cookies())
	}
}

func TestAuthentikSSOSessionCreatesSession(t *testing.T) {
	handler, store := testHandler(t)

	req := authentikSSORequest("/api/auth/sso/session?rd=/profile", "authentik-user-id", "Sso.User@Example.com", "SSO User")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Location") != "/profile" {
		t.Fatalf("unexpected success redirect %q", rec.Header().Get("Location"))
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "test_session" || !cookies[0].HttpOnly {
		t.Fatalf("unexpected SSO cookies: %#v", cookies)
	}
	if len(store.authentik) != 1 {
		t.Fatalf("expected one authentik user, got %#v", store.authentik)
	}

	meReq := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	meReq.AddCookie(cookies[0])
	meRec := httptest.NewRecorder()
	handler.ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusOK {
		t.Fatalf("me status = %d body = %s", meRec.Code, meRec.Body.String())
	}
	var me map[string]map[string]any
	if err := json.NewDecoder(meRec.Body).Decode(&me); err != nil {
		t.Fatalf("decode me: %v", err)
	}
	if me["user"]["email"] != "sso.user@example.com" || me["user"]["authProvider"] != "authentik" {
		t.Fatalf("unexpected me response: %#v", me)
	}
}

func TestAuthentikSSOSessionUpdatesExistingUser(t *testing.T) {
	handler, store := testHandler(t)

	firstReq := authentikSSORequest("/api/auth/sso/session", "same-subject", "first@example.com", "First Name")
	firstRec := httptest.NewRecorder()
	handler.ServeHTTP(firstRec, firstReq)
	if firstRec.Code != http.StatusFound {
		t.Fatalf("first status = %d body = %s", firstRec.Code, firstRec.Body.String())
	}

	secondReq := authentikSSORequest("/api/auth/sso/session", "same-subject", "second@example.com", "Second Name")
	secondReq.Header.Set("X-Authentik-Picture", "https://example.com/avatar.png")
	secondRec := httptest.NewRecorder()
	handler.ServeHTTP(secondRec, secondReq)
	if secondRec.Code != http.StatusFound {
		t.Fatalf("second status = %d body = %s", secondRec.Code, secondRec.Body.String())
	}
	if len(store.authentik) != 1 {
		t.Fatalf("expected one authentik user, got %#v", store.authentik)
	}
	userID := store.authentik["same-subject"]
	user := store.users[userID]
	if user.Email != "second@example.com" || user.DisplayName != "Second Name" || user.AvatarURL != "https://example.com/avatar.png" {
		t.Fatalf("user was not updated: %#v", user)
	}
}

func TestAuthentikSSOSessionRejectsDisabledUser(t *testing.T) {
	handler, store := testHandler(t)
	if _, err := store.UpsertAuthentikUser(context.Background(), AuthentikIdentity{
		Subject: "disabled-subject",
		Email:   "disabled@example.com",
		Name:    "Disabled User",
	}, ""); err != nil {
		t.Fatalf("upsert user: %v", err)
	}
	store.mu.Lock()
	userID := store.authentik["disabled-subject"]
	user := store.users[userID]
	user.Enabled = false
	store.users[userID] = user
	store.mu.Unlock()

	req := authentikSSORequest("/api/auth/sso/session?rd=/profile", "disabled-subject", "disabled@example.com", "Disabled User")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Location") != "http://localhost:5173/login?error=account_disabled" {
		t.Fatalf("unexpected disabled redirect %q", rec.Header().Get("Location"))
	}
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == "test_session" && cookie.Value != "" {
			t.Fatalf("disabled user received session cookie: %#v", rec.Result().Cookies())
		}
	}
}

func TestAuthentikSSOSessionRejectsExternalRedirect(t *testing.T) {
	handler, _ := testHandler(t)

	req := authentikSSORequest("/api/auth/sso/session?rd="+url.QueryEscape("https://evil.example/profile"), "safe-subject", "safe@example.com", "Safe User")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Location") != "/" {
		t.Fatalf("external redirect was not sanitized: %q", rec.Header().Get("Location"))
	}
}

func TestDesktopSSOStartRedirectsToFirstPartyLoginAndSetsContextCookies(t *testing.T) {
	handler, _ := testHandler(t)
	callbackURL := "http://localhost:43123/api/auth/oidc/callback"

	req := httptest.NewRequest(http.MethodGet, "/api/auth/desktop-sso/start?callback="+url.QueryEscape(callbackURL)+"&state=desktop-state", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Location") != "/login?desktop=1&return_to=%2Fapi%2Fauth%2Fdesktop-sso%2Fcontinue" {
		t.Fatalf("unexpected continue redirect: %q", rec.Header().Get("Location"))
	}
	cookies := cookiesByName(rec.Result().Cookies())
	callbackCookie := cookies["test_session_desktop_sso_bridge_callback"]
	if callbackCookie == nil || callbackCookie.Value != callbackURL || !callbackCookie.HttpOnly || callbackCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("unexpected bridge callback cookie: %#v", callbackCookie)
	}
	stateCookie := cookies["test_session_desktop_sso_bridge_state"]
	if stateCookie == nil || stateCookie.Value != "desktop-state" || !stateCookie.HttpOnly || stateCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("unexpected bridge state cookie: %#v", stateCookie)
	}
}

func TestDesktopSSOStartRejectsMissingState(t *testing.T) {
	handler, _ := testHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/api/auth/desktop-sso/start?callback="+url.QueryEscape("http://localhost:43123/api/auth/oidc/callback"), nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
}

func TestDesktopSSOContinueRedirectsUnauthenticatedUserToLogin(t *testing.T) {
	handler, _ := testHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/api/auth/desktop-sso/continue", nil)
	req.AddCookie(&http.Cookie{Name: "test_session_desktop_sso_bridge_callback", Value: "http://localhost:43123/api/auth/oidc/callback"})
	req.AddCookie(&http.Cookie{Name: "test_session_desktop_sso_bridge_state", Value: "desktop-state"})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Location") != "/login?desktop=1&return_to=%2Fapi%2Fauth%2Fdesktop-sso%2Fcontinue" {
		t.Fatalf("unexpected login redirect: %q", rec.Header().Get("Location"))
	}
}

func TestDesktopSSOContinueRejectsMissingBridgeCookies(t *testing.T) {
	handler, _ := testHandler(t)

	req := authentikSSORequest("/api/auth/desktop-sso/continue", "desktop-authentik-subject", "desktop.user@example.com", "Desktop User")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
}

func TestDesktopSSOContinueCreatesTicketFromBridgeCookies(t *testing.T) {
	handler, _ := testHandler(t)
	callbackURL := "http://localhost:43123/api/auth/oidc/callback"

	startReq := httptest.NewRequest(http.MethodGet, "/api/auth/desktop-sso/start?callback="+url.QueryEscape(callbackURL)+"&state=desktop-state", nil)
	startRec := httptest.NewRecorder()
	handler.ServeHTTP(startRec, startReq)
	if startRec.Code != http.StatusFound {
		t.Fatalf("start status = %d body = %s", startRec.Code, startRec.Body.String())
	}

	continueReq := authentikSSORequest(
		"/api/auth/desktop-sso/continue",
		"desktop-authentik-subject",
		"desktop.user@example.com",
		"Desktop User",
	)
	for _, cookie := range startRec.Result().Cookies() {
		continueReq.AddCookie(cookie)
	}
	continueRec := httptest.NewRecorder()
	handler.ServeHTTP(continueRec, continueReq)

	if continueRec.Code != http.StatusFound {
		t.Fatalf("continue status = %d body = %s", continueRec.Code, continueRec.Body.String())
	}
	location, err := url.Parse(continueRec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse desktop redirect: %v", err)
	}
	if location.Scheme != "http" || location.Host != "localhost:43123" || location.Path != "/api/auth/oidc/callback" {
		t.Fatalf("unexpected desktop redirect %q", continueRec.Header().Get("Location"))
	}
	if location.Query().Get("state") != "desktop-state" {
		t.Fatalf("unexpected desktop state %q", location.Query().Get("state"))
	}
	if location.Query().Get("ticket") == "" {
		t.Fatalf("missing desktop ticket in %q", continueRec.Header().Get("Location"))
	}
	cookies := cookiesByName(continueRec.Result().Cookies())
	if callbackCookie := cookies["test_session_desktop_sso_bridge_callback"]; callbackCookie == nil || callbackCookie.MaxAge != -1 {
		t.Fatalf("expected bridge callback cookie to be cleared: %#v", callbackCookie)
	}
	if stateCookie := cookies["test_session_desktop_sso_bridge_state"]; stateCookie == nil || stateCookie.MaxAge != -1 {
		t.Fatalf("expected bridge state cookie to be cleared: %#v", stateCookie)
	}
}

func TestDesktopSSOStartCreatesTicketAndBearerSession(t *testing.T) {
	handler, _ := testHandler(t)
	callbackURL := "http://localhost:43123/api/auth/oidc/callback"

	startReq := authentikSSORequest(
		"/api/auth/desktop-sso/start?callback="+url.QueryEscape(callbackURL)+"&state=desktop-state",
		"desktop-authentik-subject",
		"desktop.user@example.com",
		"Desktop User",
	)
	startRec := httptest.NewRecorder()
	handler.ServeHTTP(startRec, startReq)

	if startRec.Code != http.StatusFound {
		t.Fatalf("start status = %d body = %s", startRec.Code, startRec.Body.String())
	}
	location, err := url.Parse(startRec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse desktop redirect: %v", err)
	}
	if location.Scheme != "http" || location.Host != "localhost:43123" || location.Path != "/api/auth/oidc/callback" {
		t.Fatalf("unexpected desktop redirect %q", startRec.Header().Get("Location"))
	}
	if location.Query().Get("state") != "desktop-state" {
		t.Fatalf("unexpected desktop state %q", location.Query().Get("state"))
	}
	ticket := location.Query().Get("ticket")
	if ticket == "" {
		t.Fatalf("missing desktop ticket in %q", startRec.Header().Get("Location"))
	}

	exchangeReq := httptest.NewRequest(http.MethodPost, "/api/auth/desktop-sso/session", bytes.NewBufferString(`{"ticket":"`+ticket+`"}`))
	exchangeRec := httptest.NewRecorder()
	handler.ServeHTTP(exchangeRec, exchangeReq)
	if exchangeRec.Code != http.StatusOK {
		t.Fatalf("exchange status = %d body = %s", exchangeRec.Code, exchangeRec.Body.String())
	}
	var exchangeBody map[string]any
	if err := json.NewDecoder(exchangeRec.Body).Decode(&exchangeBody); err != nil {
		t.Fatalf("decode exchange: %v", err)
	}
	if _, exists := exchangeBody["accessToken"]; exists {
		t.Fatalf("ticket exchange must only establish a cookie session: %#v", exchangeBody)
	}
	cookies := exchangeRec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "test_session" || !cookies[0].HttpOnly {
		t.Fatalf("unexpected desktop SSO cookies: %#v", cookies)
	}
	tokenReq := httptest.NewRequest(http.MethodPost, "/api/auth/desktop-sso/token", bytes.NewBufferString(`{}`))
	tokenReq.AddCookie(cookies[0])
	tokenReq.Header.Set("X-CSRF-Token", csrfTokenForCookie(t, handler, cookies[0]))
	tokenRec := httptest.NewRecorder()
	handler.ServeHTTP(tokenRec, tokenReq)
	if tokenRec.Code != http.StatusOK {
		t.Fatalf("token status = %d body = %s", tokenRec.Code, tokenRec.Body.String())
	}
	var tokenBody map[string]any
	if err := json.NewDecoder(tokenRec.Body).Decode(&tokenBody); err != nil {
		t.Fatalf("decode token response: %v", err)
	}
	accessToken, _ := tokenBody["accessToken"].(string)
	if accessToken == "" || tokenBody["tokenType"] != "Bearer" {
		t.Fatalf("unexpected token response: %#v", tokenBody)
	}
	claims := decodeTestJWTClaims(t, accessToken)
	if claims["iss"] != "https://official.example.test" || claims["sub"] != "user:2" {
		t.Fatalf("unexpected JWT claims: %#v", claims)
	}
	if claims["scope"] != "profile market tunnel kanban im" {
		t.Fatalf("unexpected JWT scope: %#v", claims["scope"])
	}
	for _, key := range []string{"auth_provider", "auth_sub", "sid", "user_id", "email", "name", "picture", "role"} {
		if _, present := claims[key]; present {
			t.Errorf("desktop JWT contains retired claim %q", key)
		}
	}
	audiences, _ := claims["aud"].([]any)
	if len(audiences) != 1 || audiences[0] != "zenmind-services" {
		t.Fatalf("unexpected JWT audience: %#v", claims["aud"])
	}
	if int64(claims["exp"].(float64)-claims["iat"].(float64)) != int64(12*time.Hour/time.Second) {
		t.Fatalf("unexpected JWT ttl: %#v", claims)
	}

	meReq := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	meReq.AddCookie(cookies[0])
	meRec := httptest.NewRecorder()
	handler.ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusOK {
		t.Fatalf("cookie me status = %d body = %s", meRec.Code, meRec.Body.String())
	}

	secondReq := httptest.NewRequest(http.MethodPost, "/api/auth/desktop-sso/session", bytes.NewBufferString(`{"ticket":"`+ticket+`"}`))
	secondRec := httptest.NewRecorder()
	handler.ServeHTTP(secondRec, secondReq)
	if secondRec.Code != http.StatusUnauthorized {
		t.Fatalf("second exchange status = %d body = %s", secondRec.Code, secondRec.Body.String())
	}
}

func TestGoogleDesktopStartRejectsNonLoopbackCallback(t *testing.T) {
	handler, _ := testHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/api/auth/google/desktop/start?callback=https%3A%2F%2Fexample.com%2Fapi%2Fauth%2Foidc%2Fcallback&state=desktop-state", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
}

func TestGoogleDesktopStartStoresServerSideContext(t *testing.T) {
	handler, store := testHandler(t)

	callbackURL := "http://127.0.0.1:43123/api/auth/oidc/callback"
	req := httptest.NewRequest(http.MethodGet, "/api/auth/google/desktop/start?callback="+url.QueryEscape(callbackURL)+"&state=desktop-state", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	parsed, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse redirect: %v", err)
	}
	if parsed.Scheme != "https" || parsed.Host != "accounts.example.test" || parsed.Path != "/auth" {
		t.Fatalf("unexpected location %q", rec.Header().Get("Location"))
	}

	state := parsed.Query().Get("state")
	record, ok := store.oauth[tokenHash(state)]
	if !ok || record.request.Kind != "desktop" || record.request.CallbackURL != callbackURL || record.request.DesktopState != "desktop-state" {
		t.Fatalf("unexpected desktop OAuth request: %#v", record)
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Fatalf("desktop OAuth context must be server-side: %#v", rec.Result().Cookies())
	}
}

func TestGoogleDesktopCallbackCreatesTicketAndRedirectsToLoopback(t *testing.T) {
	handler, store := testHandler(t)
	callbackURL := "http://127.0.0.1:43123/api/auth/oidc/callback"
	desktopState := "desktop-state"

	startRec := startDesktopGoogleLogin(t, handler, callbackURL, desktopState)
	googleState := googleStateFromRedirect(t, startRec)
	callbackReq := httptest.NewRequest(http.MethodGet, "/api/auth/google/callback?state="+url.QueryEscape(googleState)+"&code=test-code", nil)
	for _, cookie := range startRec.Result().Cookies() {
		callbackReq.AddCookie(cookie)
	}
	callbackRec := httptest.NewRecorder()
	handler.ServeHTTP(callbackRec, callbackReq)

	if callbackRec.Code != http.StatusFound {
		t.Fatalf("status = %d body = %s", callbackRec.Code, callbackRec.Body.String())
	}
	location, err := url.Parse(callbackRec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse desktop redirect: %v", err)
	}
	if location.Scheme != "http" || location.Host != "127.0.0.1:43123" || location.Path != "/api/auth/oidc/callback" {
		t.Fatalf("unexpected desktop redirect %q", callbackRec.Header().Get("Location"))
	}
	if location.Query().Get("state") != desktopState {
		t.Fatalf("unexpected desktop state %q", location.Query().Get("state"))
	}
	if location.Query().Get("ticket") == "" {
		t.Fatalf("missing desktop ticket in %q", callbackRec.Header().Get("Location"))
	}
	for _, cookie := range callbackRec.Result().Cookies() {
		if cookie.Name == "test_session" {
			t.Fatalf("desktop callback must not set a web session cookie: %#v", callbackRec.Result().Cookies())
		}
	}
	if len(store.tickets) != 1 {
		t.Fatalf("expected one desktop ticket, got %#v", store.tickets)
	}
}

func TestDesktopSSOSessionCreatesSessionFromTicket(t *testing.T) {
	handler, _ := testHandler(t)
	ticket := createDesktopTicketFromGoogleLogin(t, handler)

	req := httptest.NewRequest(http.MethodPost, "/api/auth/desktop-sso/session", bytes.NewBufferString(`{"provider":"google","ticket":"`+ticket+`"}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "test_session" || !cookies[0].HttpOnly {
		t.Fatalf("unexpected desktop SSO cookies: %#v", cookies)
	}
}

func TestDesktopTokenRejectsMissingJWTSigner(t *testing.T) {
	handler, store := testHandlerWithoutDesktopJWT(t)
	user, err := store.UpsertAuthentikUser(context.Background(), AuthentikIdentity{
		Subject: "missing-jwt-subject",
		Email:   "missing-jwt@example.com",
		Name:    "Missing JWT",
	}, "")
	if err != nil {
		t.Fatalf("upsert user: %v", err)
	}
	ticket := "missing-jwt-ticket"
	if err := store.SaveDesktopSsoTicket(context.Background(), user.ID, tokenHash(ticket), time.Now().UTC().Add(time.Minute), "", ""); err != nil {
		t.Fatalf("save ticket: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/auth/desktop-sso/session", bytes.NewBufferString(`{"ticket":"`+ticket+`"}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("ticket exchange should establish a session before token issuance: %#v", cookies)
	}
	tokenReq := httptest.NewRequest(http.MethodPost, "/api/auth/desktop-sso/token", bytes.NewBufferString(`{}`))
	tokenReq.AddCookie(cookies[0])
	tokenReq.Header.Set("X-CSRF-Token", csrfTokenForCookie(t, handler, cookies[0]))
	tokenRec := httptest.NewRecorder()
	handler.ServeHTTP(tokenRec, tokenReq)
	if tokenRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("token status = %d body = %s", tokenRec.Code, tokenRec.Body.String())
	}
}

func TestDesktopSSOTicketCanOnlyBeConsumedOnce(t *testing.T) {
	handler, _ := testHandler(t)
	ticket := createDesktopTicketFromGoogleLogin(t, handler)

	firstReq := httptest.NewRequest(http.MethodPost, "/api/auth/desktop-sso/session", bytes.NewBufferString(`{"provider":"google","ticket":"`+ticket+`"}`))
	firstRec := httptest.NewRecorder()
	handler.ServeHTTP(firstRec, firstReq)
	if firstRec.Code != http.StatusOK {
		t.Fatalf("first status = %d body = %s", firstRec.Code, firstRec.Body.String())
	}

	secondReq := httptest.NewRequest(http.MethodPost, "/api/auth/desktop-sso/session", bytes.NewBufferString(`{"provider":"google","ticket":"`+ticket+`"}`))
	secondRec := httptest.NewRecorder()
	handler.ServeHTTP(secondRec, secondReq)
	if secondRec.Code != http.StatusUnauthorized {
		t.Fatalf("second status = %d body = %s", secondRec.Code, secondRec.Body.String())
	}
}

func TestDesktopSSOSessionRejectsExpiredTicket(t *testing.T) {
	handler, store := testHandler(t)
	user, err := store.UpsertGoogleUser(context.Background(), GoogleIdentity{
		Subject:       "expired-desktop-subject",
		Email:         "expired@example.com",
		EmailVerified: true,
		Name:          "Expired User",
	}, "")
	if err != nil {
		t.Fatalf("upsert user: %v", err)
	}
	ticket := "expired-ticket"
	if err := store.SaveDesktopSsoTicket(context.Background(), user.ID, tokenHash(ticket), time.Now().UTC().Add(-time.Minute), "", ""); err != nil {
		t.Fatalf("save ticket: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/auth/desktop-sso/session", bytes.NewBufferString(`{"provider":"google","ticket":"`+ticket+`"}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
}

func TestGoogleDesktopCallbackDoesNotIssueTicketForDisabledUser(t *testing.T) {
	handler, store := testHandler(t)
	if _, err := store.UpsertGoogleUser(context.Background(), GoogleIdentity{
		Subject:       "google-subject",
		Email:         "google-user@example.com",
		EmailVerified: true,
		Name:          "Google User",
	}, ""); err != nil {
		t.Fatalf("upsert user: %v", err)
	}
	store.mu.Lock()
	userID := store.google["google-subject"]
	user := store.users[userID]
	user.Enabled = false
	store.users[userID] = user
	store.mu.Unlock()

	startRec := startDesktopGoogleLogin(t, handler, "http://127.0.0.1:43123/api/auth/oidc/callback", "desktop-state")
	googleState := googleStateFromRedirect(t, startRec)
	callbackReq := httptest.NewRequest(http.MethodGet, "/api/auth/google/callback?state="+url.QueryEscape(googleState)+"&code=test-code", nil)
	for _, cookie := range startRec.Result().Cookies() {
		callbackReq.AddCookie(cookie)
	}
	callbackRec := httptest.NewRecorder()
	handler.ServeHTTP(callbackRec, callbackReq)

	if callbackRec.Code != http.StatusFound {
		t.Fatalf("status = %d body = %s", callbackRec.Code, callbackRec.Body.String())
	}
	location, err := url.Parse(callbackRec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse redirect: %v", err)
	}
	if location.Query().Get("error") != "account_disabled" || location.Query().Get("ticket") != "" {
		t.Fatalf("unexpected disabled user redirect %q", callbackRec.Header().Get("Location"))
	}
	if len(store.tickets) != 0 {
		t.Fatalf("disabled user should not receive ticket: %#v", store.tickets)
	}
}

func TestDesktopSSOSessionCreatesSessionFromGoogleIDToken(t *testing.T) {
	handler, store := testHandler(t)

	req := httptest.NewRequest(http.MethodPost, "/api/auth/desktop-sso/session", bytes.NewBufferString(`{"provider":"google","id_token":"desktop-id-token"}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "test_session" || !cookies[0].HttpOnly {
		t.Fatalf("unexpected desktop SSO cookies: %#v", cookies)
	}

	var body struct {
		OK   bool           `json:"ok"`
		User map[string]any `json:"user"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode desktop SSO response: %v", err)
	}
	if !body.OK || body.User["email"] != "desktop-user@example.com" {
		t.Fatalf("unexpected desktop SSO response: %#v", body)
	}
	tokenReq := httptest.NewRequest(http.MethodPost, "/api/auth/desktop-sso/token", bytes.NewBufferString(`{}`))
	tokenReq.AddCookie(cookies[0])
	tokenReq.Header.Set("X-CSRF-Token", csrfTokenForCookie(t, handler, cookies[0]))
	tokenRec := httptest.NewRecorder()
	handler.ServeHTTP(tokenRec, tokenReq)
	if tokenRec.Code != http.StatusOK {
		t.Fatalf("token status = %d body = %s", tokenRec.Code, tokenRec.Body.String())
	}
	var tokenBody struct {
		AccessToken string `json:"accessToken"`
		User        User   `json:"user"`
	}
	if err := json.NewDecoder(tokenRec.Body).Decode(&tokenBody); err != nil {
		t.Fatalf("decode token response: %v", err)
	}
	claims := decodeTestJWTClaims(t, tokenBody.AccessToken)
	if tokenBody.User.Email != "desktop-user@example.com" {
		t.Fatalf("unexpected Google desktop account email: %q", tokenBody.User.Email)
	}
	for _, key := range []string{"auth_provider", "auth_sub", "sid", "user_id", "email", "name", "picture", "role"} {
		if _, present := claims[key]; present {
			t.Errorf("desktop JWT contains retired claim %q", key)
		}
	}

	meReq := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	meReq.AddCookie(cookies[0])
	meRec := httptest.NewRecorder()
	handler.ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusOK {
		t.Fatalf("me status = %d body = %s", meRec.Code, meRec.Body.String())
	}
	if len(store.google) != 1 {
		t.Fatalf("expected one google user, got %#v", store.google)
	}
}

func TestDesktopSSOSessionRejectsInvalidGoogleIDToken(t *testing.T) {
	handler, _ := testHandler(t)

	req := httptest.NewRequest(http.MethodPost, "/api/auth/desktop-sso/session", bytes.NewBufferString(`{"provider":"google","id_token":"invalid"}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Fatalf("invalid desktop SSO set cookies: %#v", rec.Result().Cookies())
	}
}

func TestDesktopTokenRequiresCSRF(t *testing.T) {
	handler, _ := testHandler(t)
	ticket := createDesktopTicketFromGoogleLogin(t, handler)
	exchangeReq := httptest.NewRequest(http.MethodPost, "/api/auth/desktop-sso/session", bytes.NewBufferString(`{"ticket":"`+ticket+`"}`))
	exchangeRec := httptest.NewRecorder()
	handler.ServeHTTP(exchangeRec, exchangeReq)
	cookie := exchangeRec.Result().Cookies()[0]

	req := httptest.NewRequest(http.MethodPost, "/api/auth/desktop-sso/token", bytes.NewBufferString(`{}`))
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
}

func TestMarketProxyStripsSpoofedIdentityAndInjectsShortJWT(t *testing.T) {
	var received http.Header
	var receivedPath string
	market := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = r.Header.Clone()
		receivedPath = r.URL.RequestURI()
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}))
	defer market.Close()

	store := newMemoryStore()
	if err := EnsureInitialAdmin(context.Background(), store, "admin@zenmind.cc", "correct-password"); err != nil {
		t.Fatalf("init admin: %v", err)
	}
	store.mu.Lock()
	user := store.users[1]
	user.AvatarURL = "https://example.com/avatar.png"
	store.users[1] = user
	store.mu.Unlock()
	server := NewServer(store, ServerOptions{
		Login:              testLogin,
		CookieName:         "test_session",
		SessionTTL:         time.Hour,
		DesktopJWT:         testDesktopJWTConfig(t),
		SSOHeaderPrefix:    "X-Example",
		LegacyHeaderPrefix: "X-ZenMind",
		MarketServerURL:    market.URL,
		MarketAPIPath:      "/shop",
		MarketJWTAudience:  "market",
		MarketScope:        "catalog:read",
		MarketJWTTTL:       90 * time.Second,
		AvatarProxy: AvatarProxyConfig{
			Enabled:        true,
			PublicOrigin:   "https://www.zenmind.cc",
			AllowedOrigins: []string{"https://example.com"},
		},
	})
	handler := server.Routes()

	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBufferString(`{"email":"admin@zenmind.cc","password":"correct-password"}`))
	loginRec := httptest.NewRecorder()
	handler.ServeHTTP(loginRec, loginReq)
	cookie := loginRec.Result().Cookies()[0]

	req := httptest.NewRequest(http.MethodGet, "/api/market/v1/catalog?kind=skill", nil)
	req.AddCookie(cookie)
	req.Header.Set("Authorization", "Bearer attacker")
	req.Header.Set("X-ZenMind-User-ID", "999")
	req.Header.Set("X-Forwarded-User", "attacker")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if receivedPath != "/shop/v1/catalog?kind=skill" {
		t.Fatalf("market path = %q", receivedPath)
	}
	if received.Get("X-ZenMind-User-ID") != "" || received.Get("X-Forwarded-User") != "" || received.Get("Cookie") != "" {
		t.Fatalf("spoofed identity reached Market: %#v", received)
	}
	authorization := received.Get("Authorization")
	if !strings.HasPrefix(authorization, "Bearer ") {
		t.Fatalf("missing gateway JWT: %#v", received)
	}
	claims := decodeTestJWTClaims(t, strings.TrimPrefix(authorization, "Bearer "))
	if claims["sub"] != "user:1" {
		t.Fatalf("unexpected gateway subject: %#v", claims["sub"])
	}
	if claims["role"] != user.Role {
		t.Fatalf("unexpected gateway role: %#v", claims["role"])
	}
	if claims["email"] != user.Email || claims["name"] != user.DisplayName {
		t.Fatal("Market gateway JWT lost its profile claims")
	}
	for _, key := range []string{"auth_provider", "auth_sub", "sid", "user_id"} {
		if _, present := claims[key]; present {
			t.Errorf("Market gateway JWT contains retired claim %q", key)
		}
	}
	audiences, _ := claims["aud"].([]any)
	if len(audiences) != 1 || audiences[0] != "market" || claims["scope"] != "catalog:read" {
		t.Fatalf("unexpected gateway claims: %#v", claims)
	}
	if int64(claims["exp"].(float64)-claims["iat"].(float64)) != 90 {
		t.Fatalf("unexpected gateway ttl: %#v", claims)
	}
	if picture, _ := claims["picture"].(string); !strings.HasPrefix(
		picture,
		"https://www.zenmind.cc/api/auth/avatar/",
	) {
		t.Fatalf("market gateway picture exposed upstream URL: %#v", claims)
	}
}

func testHandler(t *testing.T) (http.Handler, *memoryStore) {
	t.Helper()
	return testHandlerWithDesktopJWT(t, true)
}

func testHandlerWithoutDesktopJWT(t *testing.T) (http.Handler, *memoryStore) {
	t.Helper()
	return testHandlerWithDesktopJWT(t, false)
}

func testHandlerWithDesktopJWT(t *testing.T, includeDesktopJWT bool) (http.Handler, *memoryStore) {
	t.Helper()

	store := newMemoryStore()
	if err := EnsureInitialAdmin(context.Background(), store, "admin@zenmind.cc", "correct-password"); err != nil {
		t.Fatalf("init admin: %v", err)
	}
	options := ServerOptions{
		Login:              testLogin,
		CookieName:         "test_session",
		SessionTTL:         time.Hour,
		TrustedProxyCIDRs:  []string{"192.0.2.0/24"},
		Google:             fakeGoogleProvider{},
		AuthLoginURL:       "/login",
		AuthSuccessURL:     "http://localhost:5173/login",
		AuthFailureURL:     "http://localhost:5173/login",
		SSOHeaderPrefix:    "X-ZenMind",
		SSOBridgeToken:     "test-sso-bridge-token",
		NativeCallbackPath: testAccess.NativeCallbackPath,
		Release:            testRelease,
	}
	if includeDesktopJWT {
		options.DesktopJWT = testDesktopJWTConfig(t)
	}
	server := NewServer(store, options)
	return server.Routes(), store
}

func testHandlerWithMailer(t *testing.T) (http.Handler, *memoryStore, *fakeMailer) {
	t.Helper()

	store := newMemoryStore()
	if err := EnsureInitialAdmin(context.Background(), store, "admin@zenmind.cc", "correct-password"); err != nil {
		t.Fatalf("init admin: %v", err)
	}
	mailer := &fakeMailer{}
	server := NewServer(store, ServerOptions{
		Login:              testLogin,
		CookieName:         "test_session",
		SessionTTL:         time.Hour,
		TrustedProxyCIDRs:  []string{"192.0.2.0/24"},
		Google:             fakeGoogleProvider{},
		AuthLoginURL:       "/login",
		AuthSuccessURL:     "http://localhost:5173/login",
		AuthFailureURL:     "http://localhost:5173/login",
		SSOHeaderPrefix:    "X-ZenMind",
		SSOBridgeToken:     "test-sso-bridge-token",
		NativeCallbackPath: testAccess.NativeCallbackPath,
		Release:            testRelease,
		DesktopJWT:         testDesktopJWTConfig(t),
		Mailer:             mailer,
	})
	return server.Routes(), store, mailer
}

func testDesktopJWTConfig(t *testing.T) DesktopJWTConfig {
	t.Helper()
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate test RSA key: %v", err)
	}
	return DesktopJWTConfig{
		SessionServiceScopes: []string{"market", "tunnel", "kanban", "im"},
		PrivateKeyPEM: string(pem.EncodeToMemory(&pem.Block{
			Type:  "RSA PRIVATE KEY",
			Bytes: x509.MarshalPKCS1PrivateKey(privateKey),
		})),
		Issuer:    "https://official.example.test",
		Audiences: []string{"zenmind-services"},
		KeyID:     "test-key",
		TTL:       12 * time.Hour,
	}
}

func decodeTestJWTClaims(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token is not a JWT: %q", token)
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("decode JWT header: %v", err)
	}
	var header map[string]any
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		t.Fatalf("parse JWT header: %v", err)
	}
	if header["alg"] != "RS256" || header["kid"] != "test-key" {
		t.Fatalf("unexpected JWT header: %#v", header)
	}
	claimsJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode JWT claims: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(claimsJSON, &claims); err != nil {
		t.Fatalf("parse JWT claims: %v", err)
	}
	return claims
}

func csrfTokenForCookie(t *testing.T, handler http.Handler, cookie *http.Cookie) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/auth/csrf", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("csrf status = %d body = %s", rec.Code, rec.Body.String())
	}
	var body struct {
		CSRFToken string `json:"csrfToken"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode csrf response: %v", err)
	}
	if body.CSRFToken == "" {
		t.Fatal("csrf response did not include a token")
	}
	return body.CSRFToken
}

func cookiesByName(cookies []*http.Cookie) map[string]*http.Cookie {
	result := map[string]*http.Cookie{}
	for _, cookie := range cookies {
		result[cookie.Name] = cookie
	}
	return result
}

func authentikSSORequest(target, subject, email, name string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.Header.Set("X-ZenMind-SSO-Bridge-Token", "test-sso-bridge-token")
	req.Header.Set("X-Authentik-Uid", subject)
	req.Header.Set("X-Authentik-Email", email)
	req.Header.Set("X-Authentik-Name", name)
	req.Header.Set("X-Authentik-Username", email)
	return req
}

func startDesktopGoogleLogin(t *testing.T, handler http.Handler, callbackURL, desktopState string) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequest(
		http.MethodGet,
		"/api/auth/google/desktop/start?callback="+url.QueryEscape(callbackURL)+"&state="+url.QueryEscape(desktopState),
		nil,
	)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("desktop start status = %d body = %s", rec.Code, rec.Body.String())
	}
	return rec
}

func googleStateFromRedirect(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()

	parsed, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse google redirect: %v", err)
	}
	state := parsed.Query().Get("state")
	if state == "" {
		t.Fatalf("missing google state in %q", rec.Header().Get("Location"))
	}
	return state
}

func createDesktopTicketFromGoogleLogin(t *testing.T, handler http.Handler) string {
	t.Helper()

	startRec := startDesktopGoogleLogin(t, handler, "http://127.0.0.1:43123/api/auth/oidc/callback", "desktop-state")
	googleState := googleStateFromRedirect(t, startRec)
	callbackReq := httptest.NewRequest(http.MethodGet, "/api/auth/google/callback?state="+url.QueryEscape(googleState)+"&code=test-code", nil)
	for _, cookie := range startRec.Result().Cookies() {
		callbackReq.AddCookie(cookie)
	}
	callbackRec := httptest.NewRecorder()
	handler.ServeHTTP(callbackRec, callbackReq)
	if callbackRec.Code != http.StatusFound {
		t.Fatalf("desktop callback status = %d body = %s", callbackRec.Code, callbackRec.Body.String())
	}
	location, err := url.Parse(callbackRec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse desktop callback redirect: %v", err)
	}
	ticket := location.Query().Get("ticket")
	if ticket == "" {
		t.Fatalf("missing desktop ticket in %q", callbackRec.Header().Get("Location"))
	}
	return ticket
}

type fakeGoogleProvider struct{}

func (fakeGoogleProvider) Configured() bool {
	return true
}

func (fakeGoogleProvider) AuthCodeURL(state, nonce, codeChallenge string) string {
	values := url.Values{
		"state":          {state},
		"nonce":          {nonce},
		"code_challenge": {codeChallenge},
	}
	return "https://accounts.example.test/auth?" + values.Encode()
}

func (fakeGoogleProvider) ExchangeCode(context.Context, string, string, string) (GoogleIdentity, error) {
	return GoogleIdentity{
		Subject:       "google-subject",
		Email:         "google-user@example.com",
		EmailVerified: true,
		Name:          "Google User",
		Picture:       "https://example.com/avatar.png",
	}, nil
}

func (fakeGoogleProvider) VerifyIDToken(_ context.Context, rawToken string) (GoogleIdentity, error) {
	if rawToken != "desktop-id-token" {
		return GoogleIdentity{}, context.Canceled
	}
	return GoogleIdentity{
		Subject:       "desktop-google-subject",
		Email:         "desktop-user@example.com",
		EmailVerified: true,
		Name:          "Desktop User",
		Picture:       "https://example.com/desktop-avatar.png",
	}, nil
}

type fakeMailer struct {
	ttl  time.Duration
	to   string
	code string
}

type staticInstallerCatalog struct {
	installers []release.Installer
}

func (c staticInstallerCatalog) ListInstallers(context.Context) ([]release.Installer, error) {
	return c.installers, nil
}

type failingInstallerCatalog struct{}

func (failingInstallerCatalog) ListInstallers(context.Context) ([]release.Installer, error) {
	return nil, context.DeadlineExceeded
}

func (m *fakeMailer) SendEmailCode(_ context.Context, to, code, purpose string, ttl time.Duration) error {
	m.ttl = ttl
	m.to = to
	m.code = code
	return nil
}

func (*fakeMailer) SendPasswordChanged(context.Context, string) error { return nil }
