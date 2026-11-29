package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	testGatewayClient   = "zenmind-gateway"
	testGatewayCallback = "https://gateway.zenmind.test/auth/zenmind/callback"
	testGatewayVerifier = "abcdefghijklmnopqrstuvwxyz0123456789-._~ABCDEFG"
	testGatewayService  = "fixture-status-token"
)

func TestGatewayNativeAndWebLogin(t *testing.T) {
	store, mailer := newMemoryStore(), &fakeMailer{}
	key := testDesktopJWTConfig(t)
	key.Issuer, key.KeyID = "https://official.zenmind.test", "test-k1"
	server := NewServer(store, ServerOptions{
		CookieSecure: true, DesktopJWT: key, Mailer: mailer, SSOBridgeToken: "fixture-bridge-token",
		GatewayAuth: GatewayAuthConfig{testGatewayClient, testGatewayCallback, testGatewayService},
	})
	now := time.Now().UTC().Truncate(time.Second)
	server.now = func() time.Time { return now }
	handler := server.Routes()
	request := func(method, target, body string, h *http.Cookie, csrf, bearer string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		if h != nil {
			req.AddCookie(h)
		}
		req.Header.Set("X-CSRF-Token", csrf)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if target == "/api/auth/gateway/token" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		return res
	}
	post := func(target string, cookie *http.Cookie, csrf string) *httptest.ResponseRecorder {
		return request(http.MethodPost, target, "", cookie, csrf, "")
	}
	login := func() *http.Cookie {
		res := request(http.MethodPost, "/api/auth/email-code/start", `{"email":"fixture@example.test"}`, nil, "", "")
		gatewayTestStatus(t, res, http.StatusOK)
		res = request(http.MethodPost, "/api/auth/email-code/verify", `{"email":"fixture@example.test","code":"`+mailer.code+`"}`, nil, "", "")
		gatewayTestStatus(t, res, http.StatusOK)
		return res.Result().Cookies()[0]
	}

	params := url.Values{
		"response_type": {"code"}, "client_id": {testGatewayClient}, "redirect_uri": {testGatewayCallback},
		"state": {"gateway-fixture-state"}, "code_challenge": {pkceChallenge(testGatewayVerifier)}, "code_challenge_method": {"S256"},
	}
	authorize := gatewayAuthorizePath + "?" + params.Encode()
	for k, value := range map[string]string{"redirect_uri": testGatewayCallback + "/", "client_id": "other", "code_challenge_method": "plain", "state": ""} {
		args, _ := url.ParseQuery(params.Encode())
		args.Set(k, value)
		res := request(http.MethodGet, gatewayAuthorizePath+"?"+args.Encode(), "", nil, "", "")
		gatewayTestStatus(t, res, http.StatusBadRequest)
		if res.Header().Get("Location") != "" {
			t.Fatal("invalid authorization request redirected")
		}
	}
	res := request(http.MethodGet, authorize, "", nil, "", "")
	gatewayTestStatus(t, res, http.StatusFound)
	loginURL, err := res.Result().Location()
	if err != nil || loginURL.Path != "/login" || loginURL.Query().Get("return_to") != authorize {
		t.Fatal("missing same-origin login continuation")
	}
	app, browser := login(), login()
	res = request(http.MethodGet, "/api/auth/desktop-sso/start?state=desktop-state&callback="+
		url.QueryEscape("http://127.0.0.1:43123/api/auth/oidc/callback"), "", browser, "", "")
	gatewayTestStatus(t, res, http.StatusFound)
	continueReq := httptest.NewRequest(http.MethodGet, res.Header().Get("Location"), nil)
	continueReq.AddCookie(browser)
	for _, cookie := range res.Result().Cookies() {
		continueReq.AddCookie(cookie)
	}
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, continueReq)
	gatewayTestStatus(t, res, http.StatusFound)
	desktopCallback, err := res.Result().Location()
	if err != nil || desktopCallback.Hostname() != "127.0.0.1" || desktopCallback.Query().Get("state") != "desktop-state" || desktopCallback.Query().Get("ticket") == "" {
		t.Fatal("missing Desktop loopback ticket")
	}
	res = request(http.MethodPost, "/api/auth/desktop-sso/session", `{"ticket":"`+desktopCallback.Query().Get("ticket")+`"}`, nil, "", "")
	gatewayTestStatus(t, res, http.StatusOK)
	desktop := res.Result().Cookies()[0]
	if app.Value == browser.Value || desktop.Value == browser.Value || app.Value == desktop.Value {
		t.Fatal("expected three independent Cookie sessions")
	}

	const nativePath = "/api/auth/gateway/id-token"
	gatewayTestStatus(t, post(nativePath, nil, ""), http.StatusUnauthorized)
	gatewayTestStatus(t, post(nativePath, app, ""), http.StatusForbidden)
	appCSRF := csrfTokenForCookie(t, handler, app)
	desktopCSRF := csrfTokenForCookie(t, handler, desktop)
	proof := func(rec *httptest.ResponseRecorder, wantSID bool) jwt.MapClaims {
		t.Helper()
		gatewayTestStatus(t, rec, http.StatusOK)
		var body map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || len(body) != 1 || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("unexpected proof response")
		}
		token, err := jwt.Parse(body["id_token"], func(token *jwt.Token) (any, error) {
			if token.Header["kid"] != "test-k1" {
				return nil, errors.New("unexpected signing key ID")
			}
			return &server.desktopJWTSigner.privateKey.PublicKey, nil
		}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer(key.Issuer), jwt.WithAudience(testGatewayClient),
			jwt.WithIssuedAt(), jwt.WithExpirationRequired(), jwt.WithTimeFunc(func() time.Time { return now }))
		if err != nil {
			t.Fatalf("proof verification failed: %v", err)
		}
		claims := token.Claims.(jwt.MapClaims)
		aud, _ := claims.GetAudience()
		_, sidPresent := claims["sid"]
		jti, _ := claims["jti"].(string)
		wantFields := 7
		if wantSID {
			wantFields++
		}
		if len(aud) != 1 || claims["scope"] != gatewayLoginScope || claims["sub"] != "user:1" ||
			jti == "" || claims["iat"] != float64(now.Unix()) || claims["exp"] != float64(now.Add(time.Minute).Unix()) ||
			sidPresent != wantSID || len(claims) != wantFields {
			t.Fatal("unexpected signed proof claims")
		}
		return claims
	}
	a := proof(post(nativePath, app, appCSRF), false)
	d := proof(post(nativePath, desktop, desktopCSRF), false)
	if a["jti"] == d["jti"] {
		t.Fatal("two distinct native proofs shared a jti")
	}
	gatewayTestStatus(t, post("/api/auth/desktop-sso/token", desktop, desktopCSRF), http.StatusOK)

	issueCode := func() string {
		t.Helper()
		res := request(http.MethodGet, loginURL.Query().Get("return_to"), "", browser, "", "")
		gatewayTestStatus(t, res, http.StatusFound)
		callback, err := res.Result().Location()
		if err != nil || callback.Scheme+"://"+callback.Host+callback.Path != testGatewayCallback ||
			callback.Query().Get("state") != params.Get("state") || callback.Query().Get("code") == "" ||
			res.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Fatal("unexpected authorization callback")
		}
		return callback.Query().Get("code")
	}
	exchange := func(code, client, callback, verifier string) *httptest.ResponseRecorder {
		form := url.Values{"grant_type": {"authorization_code"}, "client_id": {client}, "redirect_uri": {callback}, "code_verifier": {verifier}, "code": {code}}
		return request(http.MethodPost, "/api/auth/gateway/token", form.Encode(), nil, "", "")
	}
	code := issueCode()
	gatewayTestStatus(t, exchange(code, "other-client", testGatewayCallback, testGatewayVerifier), http.StatusBadRequest)
	gatewayTestStatus(t, exchange(code, testGatewayClient, testGatewayCallback+"/", testGatewayVerifier), http.StatusBadRequest)
	gatewayTestStatus(t, exchange(code, testGatewayClient, testGatewayCallback, strings.Repeat("z", 43)), http.StatusBadRequest)
	w := proof(exchange(code, testGatewayClient, testGatewayCallback, testGatewayVerifier), true)
	gatewayTestStatus(t, exchange(code, testGatewayClient, testGatewayCallback, testGatewayVerifier), http.StatusBadRequest)
	if w["sid"] != tokenHash(browser.Value) || w["jti"] == a["jti"] || w["jti"] == d["jti"] {
		t.Fatal("proof was not bound to the current browser session")
	}
	code = issueCode()
	now = now.Add(time.Minute)
	gatewayTestStatus(t, exchange(code, testGatewayClient, testGatewayCallback, testGatewayVerifier), http.StatusBadRequest)

	status := func(sub, sid, service string, cookie *http.Cookie) *httptest.ResponseRecorder {
		return request(http.MethodPost, "/api/auth/gateway/session-status", `{"sub":"`+sub+`","sid":"`+sid+`"}`, cookie, "", service)
	}
	assertActive := func(sub, sid string, want bool) {
		t.Helper()
		res := status(sub, sid, testGatewayService, nil)
		gatewayTestStatus(t, res, http.StatusOK)
		var state map[string]bool
		if err := json.Unmarshal(res.Body.Bytes(), &state); err != nil || len(state) != 1 || state["active"] != want {
			t.Fatalf("unexpected active status, expected %t", want)
		}
	}
	sid := w["sid"].(string)
	gatewayTestStatus(t, status("user:1", sid, "", browser), http.StatusUnauthorized)
	gatewayTestStatus(t, status("user:1", sid, "fixture-bridge-token", nil), http.StatusUnauthorized)
	gatewayTestStatus(t, status("user:01", sid, testGatewayService, nil), http.StatusBadRequest)
	gatewayTestStatus(t, request(http.MethodPost, nativePath, "", nil, "", testGatewayService), http.StatusUnauthorized)
	assertActive("user:1", sid, true)
	assertActive("user:2", sid, false)
	pending := issueCode()
	gatewayTestStatus(t, post("/api/auth/logout", browser, csrfTokenForCookie(t, handler, browser)), http.StatusOK)
	assertActive("user:1", sid, false)
	gatewayTestStatus(t, exchange(pending, testGatewayClient, testGatewayCallback, testGatewayVerifier), http.StatusBadRequest)
	proof(post(nativePath, app, appCSRF), false)
	proof(post(nativePath, desktop, desktopCSRF), false)
}

func gatewayTestStatus(t *testing.T, res *httptest.ResponseRecorder, want int) {
	t.Helper()
	if res.Code != want {
		t.Fatalf("response status = %d, want %d", res.Code, want)
	}
}

func TestGatewayStorageQueries(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxOpenConns(1)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Millisecond)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`PRAGMA foreign_keys = ON`)
	exec(`CREATE TABLE auth_user (ID_ INTEGER PRIMARY KEY, ENABLED_ INTEGER NOT NULL)`)
	exec(`CREATE TABLE auth_session (TOKEN_HASH_ TEXT PRIMARY KEY, USER_ID_ INTEGER NOT NULL, EXPIRES_AT_ TIMESTAMP NOT NULL)`)
	exec(`CREATE TABLE auth_gateway_code (CODE_HASH_ TEXT PRIMARY KEY, SESSION_HASH_ TEXT NOT NULL,
		 CLIENT_ID_ TEXT NOT NULL, REDIRECT_URI_ TEXT NOT NULL, CHALLENGE_ TEXT NOT NULL, EXPIRES_AT_ TIMESTAMP NOT NULL,
		 CONSUMED_AT_ TIMESTAMP, FOREIGN KEY (SESSION_HASH_) REFERENCES auth_session (TOKEN_HASH_) ON DELETE CASCADE)`)
	exec(`INSERT INTO auth_user VALUES (1, 1), (2, 0)`)
	exec(`INSERT INTO auth_session VALUES ('live', 1, ?), ('disabled', 2, ?), ('expired', 1, ?)`, now.Add(time.Hour), now.Add(time.Hour), now)
	store := &MySQLStore{db: db}
	challenge := pkceChallenge(testGatewayVerifier)
	save := func(code, session string, at time.Time) {
		t.Helper()
		if err := store.SaveGatewayCode(ctx, code, session, testGatewayClient, testGatewayCallback, challenge, at); err != nil {
			t.Fatal(err)
		}
	}
	save("expired-code", "live", now.Add(-time.Minute))
	if _, _, err := store.ConsumeGatewayCode(ctx, "expired-code", testGatewayClient, testGatewayCallback, challenge, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired code result: %v", err)
	}
	save("live-code", "live", now)
	for _, invalid := range [][3]string{
		{strings.ToUpper(testGatewayClient), testGatewayCallback, challenge},
		{testGatewayClient, testGatewayCallback + "/", challenge},
		{testGatewayClient, testGatewayCallback, strings.Repeat("x", 43)},
	} {
		if _, _, err := store.ConsumeGatewayCode(ctx, "live-code", invalid[0], invalid[1], invalid[2], now); !errors.Is(err, ErrNotFound) {
			t.Fatalf("incorrectly bound code result: %v", err)
		}
	}
	type outcome struct {
		id  int64
		sid string
		err error
	}
	results := make(chan outcome, 2)
	for range cap(results) {
		go func() {
			id, sid, err := store.ConsumeGatewayCode(ctx, "live-code", testGatewayClient, testGatewayCallback, challenge, now)
			results <- outcome{id, sid, err}
		}()
	}
	successes := 0
	for range cap(results) {
		result := <-results
		if result.err == nil && result.id == 1 && result.sid == "live" {
			successes++
		} else if !errors.Is(result.err, ErrNotFound) {
			t.Fatalf("unexpected concurrent consume result: %v", result.err)
		}
	}
	if successes != 1 {
		t.Fatalf("concurrent consumes succeeded %d times", successes)
	}
	assertActive := func(userID int64, sid string, want bool) {
		t.Helper()
		active, err := store.GatewaySessionActive(ctx, userID, sid, now)
		if err != nil || active != want {
			t.Fatalf("active = %t, want %t, error = %v", active, want, err)
		}
	}
	assertActive(1, "live", true)
	assertActive(2, "live", false)
	assertActive(2, "disabled", false)
	assertActive(1, "expired", false)
	for _, sid := range []string{"expired", "disabled"} {
		save(sid+"-code", sid, now)
		if _, _, err := store.ConsumeGatewayCode(ctx, sid+"-code", testGatewayClient, testGatewayCallback, challenge, now); !errors.Is(err, ErrNotFound) {
			t.Fatalf("inactive session code result: %v", err)
		}
	}
	save("pending-code", "live", now)
	if err := store.RevokeSession(ctx, "live"); err != nil {
		t.Fatal(err)
	}
	assertActive(1, "live", false)
	var count int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM auth_gateway_code WHERE SESSION_HASH_ = 'live'`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("expected session codes to be deleted, count = %d, error = %v", count, err)
	}
}

type unavailableGatewayStore struct{ Store }

func (unavailableGatewayStore) GatewaySessionActive(context.Context, int64, string, time.Time) (bool, error) {
	return false, context.DeadlineExceeded
}

func (unavailableGatewayStore) RevokeSession(context.Context, string) error {
	return context.DeadlineExceeded
}

func TestGatewayStatusAndLogoutStorageFailure(t *testing.T) {
	store := newMemoryStore()
	if err := store.CreateSession(t.Context(), 1, tokenHash("fixture-cookie"), "fixture-csrf", time.Now().Add(time.Hour), "", ""); err != nil {
		t.Fatal(err)
	}
	handler := NewServer(unavailableGatewayStore{store}, ServerOptions{
		GatewayAuth: GatewayAuthConfig{SessionStatusToken: testGatewayService},
	}).Routes()
	req := httptest.NewRequest(http.MethodPost, "/api/auth/gateway/session-status",
		strings.NewReader(`{"sub":"user:1","sid":"`+tokenHash("fixture-cookie")+`"}`))
	req.Header.Set("Authorization", "Bearer "+testGatewayService)
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	gatewayTestStatus(t, res, http.StatusServiceUnavailable)
	req = httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	req.AddCookie(&http.Cookie{Name: "zenmind_session", Value: "fixture-cookie"})
	req.Header.Set("X-CSRF-Token", "fixture-csrf")
	res = httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	gatewayTestStatus(t, res, http.StatusServiceUnavailable)
	if len(res.Result().Cookies()) != 0 {
		t.Fatal("failed logout cleared the browser cookie")
	}
}
