package auth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/linlay/zenmind-official-server/internal/config"
)

func TestDesktopOIDCMySQLLifecycle(t *testing.T) {
	dsn := os.Getenv("TEST_DESKTOP_OIDC_MYSQL_DSN")
	if dsn == "" {
		t.Skip("requires a disposable MySQL database")
	}
	statusToken, err := randomToken()
	if err != nil {
		t.Fatal(err)
	}
	testDir := t.TempDir()
	write := func(t *testing.T, name, contents string) string {
		t.Helper()
		path := filepath.Join(testDir, name)
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	const tokenFile = "gateway.key"
	tokenPath := write(t, tokenFile, statusToken+"\n")

	t.Run("environment", func(t *testing.T) {
		t.Setenv("OIDC_CLIENT_CONFIG_DIR", "")
		t.Setenv("DESKTOP_OIDC_CLIENT_ID", "native-env")
		t.Setenv("DESKTOP_OIDC_ID_TOKEN_TTL", "")
		t.Setenv("WEB_OIDC_CLIENT_ID", "gateway-env")
		t.Setenv("WEB_OIDC_ID_TOKEN_TTL", "")
		t.Setenv("WEB_OIDC_REDIRECT_URI", "https://web.example.test/login/callback")
		t.Setenv("OIDC_SESSION_STATUS_TOKEN_FILE", tokenPath)
		testDesktopOIDCLifecycle(t, dsn, 24*time.Hour, 36*time.Hour)
	})
	t.Run("yaml", func(t *testing.T) {
		write(t, "desktop.yml", "client_id: native-yaml\nid_token_ttl: 18h\n")
		write(t, "bot-gateway-web.yml", "enabled: true\nclient_id: gateway-yaml\nid_token_ttl: 30h\n"+
			"redirect_uri: https://web.example.test/yaml/callback\nsession_status_token_file: "+tokenFile+"\n")
		t.Setenv("OIDC_CLIENT_CONFIG_DIR", testDir)
		t.Setenv("DESKTOP_OIDC_ID_TOKEN_TTL", "1h")
		t.Setenv("WEB_OIDC_ID_TOKEN_TTL", "1h")
		testDesktopOIDCLifecycle(t, dsn, 18*time.Hour, 30*time.Hour)
	})
}

func testDesktopOIDCLifecycle(t *testing.T, dsn string, desktopTTL, webTTL time.Duration) {
	t.Helper()
	clients, err := config.OIDCClientsFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	client := clients.DesktopClientID
	web, err := LoadWebOIDCClient(clients.Web.ClientID, clients.Web.RedirectURL, clients.Web.StatusTokenFile, "", client)
	if err != nil {
		t.Fatal(err)
	}
	if client == "" || web == nil {
		t.Fatal("expected both OIDC clients")
	}

	store, err := OpenMySQL(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.EnsureSchema(t.Context()); err != nil {
		t.Fatal(err)
	}
	tag, err := randomToken()
	if err != nil {
		t.Fatal(err)
	}
	email := strings.ToLower(tag) + "@example.test"
	user, err := store.UpsertEmailCodeUser(t.Context(), email, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	t.Run("verified mailbox ownership", func(t *testing.T) {
		assertVerified := func(address string, want bool) {
			t.Helper()
			verified, err := store.VerifiedEmail(t.Context(), user.ID, address)
			if err != nil || verified != want {
				t.Fatalf("verified=%v want=%v err=%v", verified, want, err)
			}
		}
		assertVerified(email, true)
		assertVerified("other-"+email, false)
		if _, err := store.db.Exec("UPDATE auth_identity SET EMAIL_VERIFIED_=0 WHERE USER_ID_=?", user.ID); err != nil {
			t.Fatal(err)
		}
		assertVerified(email, false)
		if _, err := store.db.Exec("UPDATE auth_identity SET EMAIL_VERIFIED_=1 WHERE USER_ID_=?", user.ID); err != nil {
			t.Fatal(err)
		}
		duplicate, err := store.UpsertAuthentikUser(t.Context(), AuthentikIdentity{Subject: tag, Email: email}, "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		assertVerified(email, false)
		if _, err := store.db.Exec("DELETE FROM auth_user WHERE ID_=?", duplicate.ID); err != nil {
			t.Fatal(err)
		}
		assertVerified(email, true)
	})
	localToken, err := randomToken()
	if err != nil {
		t.Fatal(err)
	}
	local := &WebOIDCClient{ClientID: "fixture-secondary", RedirectURL: "http://127.0.0.1:39111/fixture/callback", StatusToken: localToken}
	server := NewServer(store, ServerOptions{
		LocalGateway:      local,
		DesktopClientID:   client,
		DesktopIDTokenTTL: clients.DesktopIDTokenTTL,
		WebOIDCClient:     web,
		WebIDTokenTTL:     clients.Web.IDTokenTTL,
		DesktopJWT:        testDesktopJWTConfig(t),
	})
	signedInAt := time.Date(2026, time.December, 2, 4, 0, 0, 0, time.UTC)
	now := signedInAt
	server.now = func() time.Time { return now }
	handler := server.Routes()
	session, _, expiry, err := server.createSession(httptest.NewRequest("GET", "/", nil), user.ID)
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path string, form url.Values, bearer string, browser bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		if method == "POST" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if browser {
			req.AddCookie(server.sessionCookie(session, expiry))
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	body := func(t *testing.T, rec *httptest.ResponseRecorder, expected int) map[string]any {
		t.Helper()
		if rec.Code != expected {
			t.Fatalf("expected HTTP %d, got %d", expected, rec.Code)
		}
		var value map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &value); err != nil {
			t.Fatal("invalid response JSON")
		}
		return value
	}
	credential := func(t *testing.T, response map[string]any, field string) string {
		t.Helper()
		raw, ok := response[field].(string)
		if !ok || raw == "" {
			t.Fatalf("missing %s", field)
		}
		return raw
	}
	parse := func(t *testing.T, raw, audience string) jwt.MapClaims {
		t.Helper()
		token, err := jwt.Parse(raw, func(*jwt.Token) (any, error) { return &server.identitySigner.privateKey.PublicKey, nil },
			jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer(server.identitySigner.issuer), jwt.WithAudience(audience),
			jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithTimeFunc(server.now))
		if err != nil {
			t.Fatal("invalid signed token")
		}
		return token.Claims.(jwt.MapClaims)
	}
	assertTimes := func(t *testing.T, claims jwt.MapClaims, ttl time.Duration, label string) {
		t.Helper()
		iat, errIAT := claims.GetIssuedAt()
		exp, errEXP := claims.GetExpirationTime()
		if errIAT != nil || errEXP != nil || iat == nil || exp == nil {
			t.Fatal("missing or invalid iat or exp")
		}
		delta := exp.Unix() - iat.Unix()
		t.Logf("%s iat=%s exp=%s exp-iat=%d", label, iat.UTC().Format(time.RFC3339), exp.UTC().Format(time.RFC3339), delta)
		if iat.Unix() != now.Unix() || delta != int64(ttl/time.Second) {
			t.Fatal("unexpected token times")
		}
	}
	redirect := "http://127.0.0.1:39000/api/auth/oidc/callback"
	verifier, _ := randomToken()
	q := url.Values{"client_id": {client}, "redirect_uri": {redirect}, "state": {"state-for-this-attempt"}, "nonce": {"nonce-for-this-attempt"}, "code_challenge": {pkceChallenge(verifier)}, "code_challenge_method": {"S256"}, "response_type": {"code"}, "scope": {"openid profile email"}}
	discovery := body(t, request("GET", "/.well-known/openid-configuration", nil, "", false), 200)
	if discovery["issuer"] != server.identitySigner.issuer {
		t.Fatal("unexpected issuer")
	}
	body(t, request("GET", "/oauth2/jwks", nil, "", false), 200)
	if r := request("GET", "/oauth2/authorize?"+q.Encode(), nil, "", false); r.Code != 303 || !strings.Contains(r.Header().Get("Location"), "return_to=") {
		t.Fatal("missing browser login continuation")
	}
	start := func() string {
		t.Helper()
		rec := request("GET", "/oauth2/authorize?"+q.Encode(), nil, "", true)
		loc, err := url.Parse(rec.Header().Get("Location"))
		if err != nil || rec.Code != 303 || loc.Query().Get("state") != q.Get("state") || loc.Query().Get("code") == "" {
			t.Fatal("invalid native callback")
		}
		return loc.Query().Get("code")
	}
	redeem := func(t *testing.T, code, proof string, status int) map[string]any {
		t.Helper()
		return body(t, request("POST", "/oauth2/token", url.Values{"client_id": {client}, "grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {proof}, "redirect_uri": {redirect}}, "", false), status)
	}
	refresh := func(t *testing.T, clientID, token string, status int) map[string]any {
		t.Helper()
		response := body(t, request("POST", "/oauth2/token", url.Values{"client_id": {clientID}, "grant_type": {"refresh_token"}, "refresh_token": {token}}, "", false), status)
		if status == http.StatusBadRequest && response["error"] != "invalid_grant" {
			t.Fatal("expected invalid_grant on rejected refresh")
		}
		return response
	}
	code := start()
	bad, _ := randomToken()
	if redeem(t, code, bad, 400)["error"] != "invalid_grant" {
		t.Fatal("wrong PKCE verifier accepted")
	}
	first := redeem(t, code, verifier, 200)
	id := parse(t, credential(t, first, "id_token"), client)
	assertTimes(t, id, desktopTTL, "Desktop login ID token")
	if id["nonce"] != q.Get("nonce") || id["sid"] != nil {
		t.Fatal("unexpected desktop login claims")
	}
	desktopAccess := credential(t, first, "access_token")
	assertTimes(t, parse(t, desktopAccess, "zenmind-services"), 12*time.Hour, "Desktop login access token")
	info := body(t, request("GET", "/api/userinfo", nil, desktopAccess, false), 200)
	sub, _ := id.GetSubject()
	if info["sub"] != sub || info["email"] != email {
		t.Fatal("wrong profile")
	}
	body(t, request("GET", "/api/userinfo", nil, credential(t, first, "id_token"), false), 401)
	firstRefresh := credential(t, first, "refresh_token")
	refresh(t, web.ClientID, firstRefresh, 400)
	now = now.Add(time.Minute)
	next := refresh(t, client, firstRefresh, 200)
	nextID := parse(t, credential(t, next, "id_token"), client)
	assertTimes(t, nextID, desktopTTL, "Desktop refresh ID token")
	assertTimes(t, parse(t, credential(t, next, "access_token"), "zenmind-services"), 12*time.Hour, "Desktop refresh access token")
	nextRefresh := credential(t, next, "refresh_token")
	if nextID["sub"] != sub || nextID["nonce"] != nil || nextRefresh == firstRefresh {
		t.Fatal("invalid desktop refresh response")
	}
	refresh(t, client, firstRefresh, 400)
	refresh(t, client, nextRefresh, 400)
	q.Set("scope", "openid")
	last := redeem(t, start(), verifier, 200)
	minimal := body(t, request("GET", "/api/userinfo", nil, last["access_token"].(string), false), 200)
	if len(minimal) != 1 || minimal["sub"] != sub {
		t.Fatal("wrong minimal profile")
	}
	rec := request("POST", "/oauth2/revoke", url.Values{"client_id": {client}, "token": {last["refresh_token"].(string)}}, "", false)
	if rec.Code != http.StatusOK {
		t.Fatal("revocation failed")
	}
	refresh(t, client, last["refresh_token"].(string), 400)
	code = start()
	now = now.Add(10 * time.Minute)
	redeem(t, code, verifier, 400)
	now = now.Add(-10 * time.Minute)
	t.Run("local web isolation", func(t *testing.T) {
		params := url.Values{"client_id": {local.ClientID}, "redirect_uri": {local.RedirectURL}, "response_type": {"code"}, "scope": {"openid"},
			"nonce": {"local-nonce"}, "state": {"local-state"}, "code_challenge_method": {"S256"}, "code_challenge": {pkceChallenge(verifier)}}
		record := request("GET", "/oauth2/authorize?"+params.Encode(), nil, "", true)
		location, err := url.Parse(record.Header().Get("Location"))
		if err != nil || record.Code != 303 || location.Query().Get("code") == "" || !strings.HasPrefix(location.String(), local.RedirectURL+"?") {
			t.Fatal("missing local callback")
		}
		form := url.Values{"grant_type": {"authorization_code"}, "code": {location.Query().Get("code")}, "code_verifier": {verifier}, "client_id": {web.ClientID}, "redirect_uri": {web.RedirectURL}}
		body(t, request("POST", "/oauth2/token", form, "", false), 400)
		form.Set("client_id", local.ClientID)
		form.Set("redirect_uri", local.RedirectURL)
		for _, wrong := range []string{"", web.StatusToken} {
			body(t, request("POST", "/oauth2/token", form, wrong, false), 401)
		}
		result := body(t, request("POST", "/oauth2/token", form, localToken, false), 200)
		claims := parse(t, credential(t, result, "id_token"), local.ClientID)
		if claims["sid"] != tokenHash(session) || claims["nonce"] != "local-nonce" {
			t.Fatal("wrong local identity binding")
		}
		refresh(t, web.ClientID, credential(t, result, "refresh_token"), 400)
	})
	t.Run("web client", func(t *testing.T) {
		params := url.Values{"client_id": {web.ClientID}, "redirect_uri": {web.RedirectURL}, "response_type": {"code"}, "scope": {"openid"},
			"nonce": {"web-nonce"}, "state": {"web-state"}, "code_challenge_method": {"S256"}, "code_challenge": {pkceChallenge(verifier)}}
		authorize := func(browser bool) *httptest.ResponseRecorder {
			t.Helper()
			return request("GET", "/oauth2/authorize?"+params.Encode(), nil, "", browser)
		}
		params.Set("redirect_uri", redirect)
		body(t, authorize(false), 400)
		params.Set("redirect_uri", web.RedirectURL)
		params.Set("client_id", client)
		body(t, authorize(false), 400)
		params.Set("client_id", web.ClientID)
		if rec := authorize(false); rec.Code != 303 || !strings.Contains(rec.Header().Get("Location"), "return_to=") {
			t.Fatal("missing anonymous web login continuation")
		}
		webCode := func() string {
			t.Helper()
			rec := authorize(true)
			loc, err := url.Parse(rec.Header().Get("Location"))
			if err != nil || rec.Code != 303 || loc.Scheme+"://"+loc.Host+loc.Path != web.RedirectURL || loc.Query().Get("state") != "web-state" || loc.Query().Get("code") == "" {
				t.Fatal("invalid web callback")
			}
			return loc.Query().Get("code")
		}
		exchange := func(code, verifier string, status int) map[string]any {
			t.Helper()
			return body(t, request("POST", "/oauth2/token", url.Values{"client_id": {web.ClientID}, "redirect_uri": {web.RedirectURL}, "grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}}, "", false), status)
		}
		exchange(start(), verifier, 400)
		code := webCode()
		redeem(t, code, verifier, 400)
		exchange(code, bad, 400)
		result := exchange(code, verifier, 200)
		exchange(code, verifier, 400)
		claims := parse(t, credential(t, result, "id_token"), web.ClientID)
		assertTimes(t, claims, webTTL, "Web login ID token")
		idAud, _ := claims.GetAudience()
		if !slices.Equal(idAud, []string{web.ClientID}) || claims["scope"] != nil || claims["sub"] != sub || claims["sid"] != tokenHash(session) || claims["nonce"] != "web-nonce" {
			t.Fatal("invalid identity or session binding")
		}
		verifyAccess := func(response map[string]any, label string) {
			t.Helper()
			raw := credential(t, response, "access_token")
			audience := server.identitySigner.issuer + "/api/userinfo"
			access := parse(t, raw, audience)
			assertTimes(t, access, 5*time.Minute, label)
			audiences, _ := access.GetAudience()
			info := body(t, request("GET", "/api/userinfo", nil, raw, false), 200)
			if len(info) != 1 || info["sub"] != sub || response["scope"] != "openid" || access["scope"] != "openid" || !slices.Equal(audiences, []string{audience}) {
				t.Fatal("web access token has unexpected audience or profile access")
			}
		}
		verifyAccess(result, "Web login access token")
		params.Set("scope", "openid email")
		emailGrant := exchange(webCode(), verifier, 200)
		for _, grant := range []map[string]any{emailGrant, refresh(t, web.ClientID, credential(t, emailGrant, "refresh_token"), 200)} {
			info := body(t, request("GET", "/api/userinfo", nil, credential(t, grant, "access_token"), false), 200)
			if len(info) != 3 || info["sub"] != sub || info["email"] != email || info["email_verified"] != true {
				t.Fatal("web email grant did not return the verified mailbox")
			}
		}
		params.Set("scope", "openid models:invoke")
		loc, err := url.Parse(authorize(true).Header().Get("Location"))
		if err != nil || loc.Query().Get("error") != "invalid_scope" {
			t.Fatal("web login accepted model scope")
		}
		params.Set("scope", "openid")
		body(t, request("GET", "/api/userinfo", nil, credential(t, result, "id_token"), false), 401)
		firstRefresh := credential(t, result, "refresh_token")
		refresh(t, client, firstRefresh, 400)
		now = now.Add(time.Minute)
		next := refresh(t, web.ClientID, firstRefresh, 200)
		nextID := parse(t, credential(t, next, "id_token"), web.ClientID)
		assertTimes(t, nextID, webTTL, "Web refresh ID token")
		verifyAccess(next, "Web refresh access token")
		nextRefresh := credential(t, next, "refresh_token")
		if nextID["sub"] != sub || nextID["sid"] != tokenHash(session) || nextID["nonce"] != nil || nextRefresh == firstRefresh {
			t.Fatal("invalid web refresh response")
		}
		refresh(t, web.ClientID, firstRefresh, 400)
		refresh(t, web.ClientID, nextRefresh, 400)

		toRevoke := credential(t, exchange(webCode(), verifier, 200), "refresh_token")
		if rec := request("POST", "/oauth2/revoke", url.Values{"client_id": {web.ClientID}, "token": {toRevoke}}, "", false); rec.Code != http.StatusOK {
			t.Fatal("web revocation failed")
		}
		refresh(t, web.ClientID, toRevoke, 400)
		toExpire := credential(t, exchange(webCode(), verifier, 200), "refresh_token")
		activeTime := now
		now = signedInAt.Add(server.sessionTTL)
		refresh(t, web.ClientID, toExpire, 400)
		now = activeTime
		status := func(subject, credential string, expected int) any {
			input, _ := json.Marshal(map[string]string{"sid": tokenHash(session), "sub": subject})
			req := httptest.NewRequest("POST", "/api/auth/session-status", strings.NewReader(string(input)))
			req.Header.Set("Authorization", "Bearer "+credential)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			return body(t, rec, expected)["active"]
		}
		status(sub, "wrong", 401)
		if status(sub, web.StatusToken, 200) != true || status("other", web.StatusToken, 200) != false {
			t.Fatal("wrong session status")
		}
		// Website logout invalidates pending login codes and refresh tokens.
		toLogOut := credential(t, exchange(webCode(), verifier, 200), "refresh_token")
		pending := webCode()
		if err := store.RevokeSession(t.Context(), tokenHash(session)); err != nil {
			t.Fatal(err)
		}
		exchange(pending, verifier, 400)
		refresh(t, web.ClientID, toLogOut, 400)
		if status(sub, web.StatusToken, 200) != false {
			t.Fatal("website logout left the session active")
		}
	})
}
