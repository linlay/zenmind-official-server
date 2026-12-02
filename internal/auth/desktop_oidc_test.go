package auth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestDesktopOIDCMySQLLifecycle(t *testing.T) {
	dsn := os.Getenv("TEST_DESKTOP_OIDC_MYSQL_DSN")
	if dsn == "" {
		t.Skip("requires a disposable MySQL database")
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
	const client = "native-client"
	web := &WebOIDCClient{ClientID: "web-client", RedirectURL: "https://web.example.test/login/callback", StatusToken: "fixture-service-token", ModelGrantToken: "fixture-model-service-token"}
	server := NewServer(store, ServerOptions{DesktopClientID: client, WebOIDCClient: web, DesktopJWT: testDesktopJWTConfig(t)})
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
	body := func(rec *httptest.ResponseRecorder, expected int) map[string]any {
		t.Helper()
		if rec.Code != expected {
			t.Fatalf("expected HTTP %d, got %d", expected, rec.Code)
		}
		var value map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	redirect := "http://127.0.0.1:39000/api/auth/oidc/callback"
	verifier, _ := randomToken()
	q := url.Values{"client_id": {client}, "redirect_uri": {redirect}, "state": {"state-for-this-attempt"}, "nonce": {"nonce-for-this-attempt"}, "code_challenge": {pkceChallenge(verifier)}, "code_challenge_method": {"S256"}, "response_type": {"code"}, "scope": {"openid profile email"}}
	discovery := body(request("GET", "/.well-known/openid-configuration", nil, "", false), 200)
	if discovery["issuer"] != server.desktopJWTSigner.issuer {
		t.Fatal("unexpected issuer")
	}
	body(request("GET", "/oauth2/jwks", nil, "", false), 200)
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
	redeem := func(code, proof string, status int) map[string]any {
		return body(request("POST", "/oauth2/token", url.Values{"client_id": {client}, "grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {proof}, "redirect_uri": {redirect}}, "", false), status)
	}
	refresh := func(token string, status int) map[string]any {
		return body(request("POST", "/oauth2/token", url.Values{"client_id": {client}, "grant_type": {"refresh_token"}, "refresh_token": {token}}, "", false), status)
	}
	code := start()
	bad, _ := randomToken()
	if redeem(code, bad, 400)["error"] != "invalid_grant" {
		t.Fatal("wrong PKCE verifier accepted")
	}
	first := redeem(code, verifier, 200)
	id, err := jwt.Parse(first["id_token"].(string), func(*jwt.Token) (any, error) { return &server.desktopJWTSigner.privateKey.PublicKey, nil }, jwt.WithAudience(client), jwt.WithIssuer(server.desktopJWTSigner.issuer), jwt.WithExpirationRequired())
	if err != nil || id.Claims.(jwt.MapClaims)["nonce"] != q.Get("nonce") {
		t.Fatal("invalid signed ID token")
	}
	info := body(request("GET", "/api/userinfo", nil, first["access_token"].(string), false), 200)
	sub, _ := id.Claims.GetSubject()
	if info["sub"] != sub || info["email"] != email {
		t.Fatal("wrong profile")
	}
	body(request("GET", "/api/userinfo", nil, first["id_token"].(string), false), 401)
	next := refresh(first["refresh_token"].(string), 200)
	if next["id_token"] != nil || next["refresh_token"] == first["refresh_token"] {
		t.Fatal("unexpected refresh response")
	}
	refresh(first["refresh_token"].(string), 400)
	refresh(next["refresh_token"].(string), 400)
	q.Set("scope", "openid")
	last := redeem(start(), verifier, 200)
	minimal := body(request("GET", "/api/userinfo", nil, last["access_token"].(string), false), 200)
	if len(minimal) != 1 || minimal["sub"] != sub {
		t.Fatal("wrong minimal profile")
	}
	rec := request("POST", "/oauth2/revoke", url.Values{"client_id": {client}, "token": {last["refresh_token"].(string)}}, "", false)
	if rec.Code != http.StatusOK {
		t.Fatal("revocation failed")
	}
	refresh(last["refresh_token"].(string), 400)
	code = start()
	server.now = func() time.Time { return time.Now().Add(10 * time.Minute) }
	redeem(code, verifier, 400)
	server.now = time.Now
	t.Run("web client", func(t *testing.T) {
		params := url.Values{"client_id": {web.ClientID}, "redirect_uri": {web.RedirectURL}, "response_type": {"code"}, "scope": {"openid"},
			"nonce": {"web-nonce"}, "state": {"web-state"}, "code_challenge_method": {"S256"}, "code_challenge": {pkceChallenge(verifier)}}
		authorize := func(browser bool) *httptest.ResponseRecorder {
			t.Helper()
			return request("GET", "/oauth2/authorize?"+params.Encode(), nil, "", browser)
		}
		params.Set("redirect_uri", redirect)
		body(authorize(false), 400)
		params.Set("redirect_uri", web.RedirectURL)
		params.Set("client_id", client)
		body(authorize(false), 400)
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
			return body(request("POST", "/oauth2/token", url.Values{"client_id": {web.ClientID}, "redirect_uri": {web.RedirectURL}, "grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}}, "", false), status)
		}
		exchange(start(), verifier, 400)
		code := webCode()
		redeem(code, verifier, 400)
		exchange(code, bad, 400)
		result := exchange(code, verifier, 200)
		exchange(code, verifier, 400)
		if result["scope"] != "openid" || result["refresh_token"] != nil {
			t.Fatal("web login returned desktop grants")
		}
		token, err := jwt.Parse(result["id_token"].(string), func(*jwt.Token) (any, error) { return &server.desktopJWTSigner.privateKey.PublicKey, nil },
			jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer(server.desktopJWTSigner.issuer), jwt.WithAudience(web.ClientID), jwt.WithExpirationRequired())
		if err != nil {
			t.Fatal(err)
		}
		claims := token.Claims.(jwt.MapClaims)
		idAud, _ := claims.GetAudience()
		if !slices.Equal(idAud, []string{web.ClientID}) || claims["scope"] != nil || claims["sub"] != sub || claims["sid"] != tokenHash(session) || claims["nonce"] != "web-nonce" {
			t.Fatal("invalid identity or session binding")
		}
		info := body(request("GET", "/api/userinfo", nil, result["access_token"].(string), false), 200)
		access := decodeTestJWTClaims(t, result["access_token"].(string))
		if len(info) != 1 || info["sub"] != sub || access["scope"] != "openid" || !slices.Equal(access["aud"].([]any), []any{server.desktopJWTSigner.issuer + "/api/userinfo"}) {
			t.Fatal("web access token has unexpected audience or profile access")
		}
		body(request("GET", "/api/userinfo", nil, result["id_token"].(string), false), 401)
		params.Set("scope", "openid models:invoke")
		loc, err := url.Parse(authorize(true).Header().Get("Location"))
		if err != nil || loc.Query().Get("error") != "invalid_scope" {
			t.Fatal("web login accepted model scope")
		}
		params.Set("scope", "openid")
		const bot = "f9be00af-121f-4b16-9782-a80b8c1c43ab"
		grant := func(owner, serviceToken string, status int) map[string]any {
			t.Helper()
			input, _ := json.Marshal(map[string]string{"sid": tokenHash(session), "sub": owner, "bot_id": bot})
			req := httptest.NewRequest("POST", "/api/auth/bot-model-grant", strings.NewReader(string(input)))
			req.Header.Set("Authorization", "Bearer "+serviceToken)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			return body(rec, status)
		}
		grant(sub, web.StatusToken, 401)
		grant(sub, result["access_token"].(string), 401)
		grant("other", web.ModelGrantToken, 403)
		issued := grant(sub, web.ModelGrantToken, 200)
		verified, err := jwt.Parse(issued["access_token"].(string),
			func(*jwt.Token) (any, error) { return &server.desktopJWTSigner.privateKey.PublicKey, nil },
			jwt.WithIssuer(server.desktopJWTSigner.issuer), jwt.WithAudience("zenmind-services"),
			jwt.WithValidMethods([]string{"RS256"}), jwt.WithExpirationRequired(),
		)
		if err != nil {
			t.Fatal("invalid model access signature or claims")
		}
		model := verified.Claims.(jwt.MapClaims)
		issuedAt, _ := model.GetIssuedAt()
		expiresAt, _ := model.GetExpirationTime()
		if issuedAt == nil || expiresAt == nil || expiresAt.Sub(issuedAt.Time) != 5*time.Minute {
			t.Fatal("unexpected model access token lifetime")
		}
		modelAud, _ := model.GetAudience()
		if !slices.Equal(modelAud, []string{"zenmind-services"}) || model["scope"] != "models:invoke" || model["sub"] != sub || model["bot_id"] != bot || model["jti"] == nil || issued["refresh_token"] != nil || issued["id_token"] != nil {
			t.Fatal("unexpected model grant")
		}
		status := func(subject, credential string, expected int) any {
			input, _ := json.Marshal(map[string]string{"sid": tokenHash(session), "sub": subject})
			req := httptest.NewRequest("POST", "/api/auth/session-status", strings.NewReader(string(input)))
			req.Header.Set("Authorization", "Bearer "+credential)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			return body(rec, expected)["active"]
		}
		status(sub, "wrong", 401)
		if status(sub, web.StatusToken, 200) != true || status("other", web.StatusToken, 200) != false {
			t.Fatal("wrong session status")
		}
		// A grant created before website logout must also become unusable.
		pending := webCode()
		if err := store.RevokeSession(t.Context(), tokenHash(session)); err != nil {
			t.Fatal(err)
		}
		grant(sub, web.ModelGrantToken, 403)
		exchange(pending, verifier, 400)
		if status(sub, web.StatusToken, 200) != false {
			t.Fatal("website logout left the session active")
		}
	})
}
