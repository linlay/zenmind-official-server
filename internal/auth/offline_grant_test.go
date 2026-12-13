package auth

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/linlay/zenmind-official-server/internal/config"
)

func TestTokenPolicyByClient(t *testing.T) {
	short, long := 3*time.Minute, 51*time.Minute
	web := &WebOIDCClient{ClientID: "web"}
	local := &WebOIDCClient{ClientID: "local", StatusToken: "private"}
	s := NewServer(newMemoryStore(), ServerOptions{DesktopClientID: "native", WebOIDCClient: web, LocalGateway: local, DesktopJWT: testDesktopJWTConfig(t),
		LocalIDTokenTTL: 15 * time.Minute, TokenPolicies: map[string]config.TokenPolicy{
			"native": {AccessTTL: &long},
			"web":    {GrantTypes: []string{"authorization_code"}, AccessTTL: &short, CodeTTL: &short},
			"local":  {AccessTTL: &short},
		}})
	for _, tc := range []struct {
		client     string
		access, id time.Duration
		refresh    bool
	}{
		{"web", short, 36 * time.Hour, false}, {"native", long, 24 * time.Hour, true}, {"local", short, 15 * time.Minute, true},
	} {
		out, err := s.oidcTokenResponse(tc.client, oidcGrant{Subject: "user:1", Scope: "openid"}, "user", "secret", false, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		claims := decodeTestJWTClaims(t, out["id_token"].(string))
		_, refresh := out["refresh_token"]
		if out["expires_in"] != int64(tc.access.Seconds()) || claims["exp"].(float64)-claims["iat"].(float64) != tc.id.Seconds() || refresh != tc.refresh {
			t.Errorf("wrong issuance policy for %s", tc.client)
		}
	}
	s.tokenPolicies["native"] = config.TokenPolicy{AllowedScopes: []string{"openid"}, ServiceScopes: []string{"market"}}
	if _, err := s.oidcTokenResponse("native", oidcGrant{Subject: "user:1", Scope: "openid email"}, "user", "secret", true, time.Now()); err != ErrNotFound {
		t.Fatal("refresh retained a disallowed scope")
	}
	result, err := s.oidcTokenResponse("native", oidcGrant{Subject: "user:1", Scope: "openid"}, "user", "secret", true, time.Now())
	if err != nil || result["scope"] != "openid market" {
		t.Fatal("service scope restriction ignored")
	}
	if s.codeTTL("web") != short || s.codeTTL("native") != 2*time.Minute {
		t.Fatal("code TTL leaked between clients")
	}
	for _, g := range []string{"refresh_token", config.TokenExchangeGrant} {
		req := httptest.NewRequest("POST", "/oauth2/token", strings.NewReader(url.Values{"grant_type": {g}, "client_id": {"web"}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		s.Routes().ServeHTTP(w, req)
		if w.Code != 400 || !strings.Contains(w.Body.String(), "unauthorized_client") {
			t.Fatal(w.Code, w.Body.String())
		}
	}
}

func TestOfflineExchangeMySQL(t *testing.T) {
	dsn := os.Getenv("TEST_DESKTOP_OIDC_MYSQL_DSN")
	if dsn == "" {
		t.Skip("requires disposable MySQL")
	}
	ctx := t.Context()
	db, err := OpenMySQL(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = db.EnsureSchema(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = db.db.ExecContext(ctx, botOfflineSchema); err != nil {
		t.Fatal(err)
	}
	user, err := db.UpsertEmailCodeUser(ctx, uuid.NewString()+"@example.test", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	web := &WebOIDCClient{ClientID: "client-a", OfflineGrantToken: uuid.NewString(), StatusToken: uuid.NewString()}
	ttl := 17 * time.Minute
	exchange := &config.ExchangePolicy{Audience: "service-a", Scope: "tasks:execute", AccessTTL: &ttl}
	s := NewServer(db, ServerOptions{WebOIDCClient: web, DesktopClientID: "native", DesktopJWT: testDesktopJWTConfig(t), TokenPolicies: map[string]config.TokenPolicy{web.ClientID: {GrantTypes: []string{"authorization_code", "refresh_token", config.TokenExchangeGrant}, Exchange: exchange}}})
	handler := s.Routes()
	session, _, _, err := s.createSession(httptest.NewRequest("GET", "/", nil), user.ID)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := s.jwtSubject(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	grant := uuid.NewString()
	idToken := func(client string) string {
		tok, err := s.signIDToken(client, sub, "nonce", tokenHash(session), s.now(), time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	current, _ := randomToken()
	next, _ := randomToken()
	form := url.Values{"client_id": {web.ClientID}, "grant_type": {config.TokenExchangeGrant}, "grant_id": {grant}, "refresh_hash": {tokenHash(current)}, "scope": {exchange.Scope}, "audience": {exchange.Audience}, "subject_token_type": {idTokenType}, "subject_token": {idToken(web.ClientID)}}
	send := func(f url.Values, bearer string, status int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(f.Encode()))
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if exchange.RefreshTTL != nil && status == 400 && !strings.Contains(w.Body.String(), "grant_expired") {
			t.Fatal("expired grant did not request a new login")
		}
		if w.Code != status || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("result %d, want %d", w.Code, status)
		}
		if status != 200 {
			return
		}
		var out struct {
			Access string `json:"access_token"`
			TTL    int    `json:"expires_in"`
			Issued string `json:"issued_token_type"`
		}
		if json.Unmarshal(w.Body.Bytes(), &out) != nil || out.TTL != int(ttl.Seconds()) || out.Issued != accessTokenType {
			t.Fatal("wrong response")
		}
		claims := jwt.MapClaims{}
		_, err := jwt.ParseWithClaims(out.Access, claims, func(*jwt.Token) (any, error) { return &s.identitySigner.privateKey.PublicKey, nil }, jwt.WithAudience(exchange.Audience), jwt.WithValidMethods([]string{"RS256"}))
		if err != nil || claims["grant_id"] != grant || claims["client_id"] != web.ClientID || claims["scope"] != exchange.Scope || claims["sub"] != sub || claims["bot_id"] != nil || claims["sid"] != nil {
			t.Fatal("incorrect signed identity")
		}
	}
	send(form, web.StatusToken, 401)
	for field, bad := range map[string]string{"subject_token": idToken("native"), "scope": "admin", "audience": "other", "sub": "user:42", "bot_id": uuid.NewString(), "expires_in": "99999"} {
		old := form.Get(field)
		form.Set(field, bad)
		send(form, web.OfflineGrantToken, 400)
		if old == "" {
			form.Del(field)
		} else {
			form.Set(field, old)
		}
	}
	send(form, web.OfflineGrantToken, 200)
	send(form, web.OfflineGrantToken, 200)
	if err := db.RevokeSession(ctx, tokenHash(session)); err != nil {
		t.Fatal(err)
	}
	send(form, web.OfflineGrantToken, 400)
	refresh := url.Values{"client_id": {web.ClientID}, "grant_type": {"refresh_token"}, "grant_id": {grant}, "sub": {sub}, "refresh_token": {current}, "next_refresh_token": {next}}
	exchange.Scope = "admin"
	send(refresh, web.OfflineGrantToken, 400)
	exchange.Scope = "tasks:execute"
	refresh.Set("grant_id", uuid.NewString())
	send(refresh, web.OfflineGrantToken, 400)
	refresh.Set("grant_id", grant)
	send(refresh, web.OfflineGrantToken, 200)
	send(refresh, web.OfflineGrantToken, 200)
	manage := func(action string, want int) {
		t.Helper()
		data, _ := json.Marshal(map[string]string{"client_id": web.ClientID, "grant_id": grant, "sub": sub})
		req := httptest.NewRequest("POST", "/api/auth/grants/"+action, bytes.NewReader(data))
		req.Header.Set("Authorization", "Bearer "+web.OfflineGrantToken)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatal(action, w.Code)
		}
	}
	manage("status", 204)
	age := time.Hour
	exchange.RefreshTTL = &age
	if _, err := db.db.ExecContext(ctx, "UPDATE auth_bot_model_grant SET CREATED_AT_=CURRENT_TIMESTAMP(3) - INTERVAL 2 HOUR WHERE GRANT_ID_=?", grant); err != nil {
		t.Fatal(err)
	}
	manage("status", 403)
	send(refresh, web.OfflineGrantToken, 400)
	exchange.RefreshTTL = nil
	manage("revoke", 204)
	manage("status", 403)
	send(refresh, web.OfflineGrantToken, 400)
}
