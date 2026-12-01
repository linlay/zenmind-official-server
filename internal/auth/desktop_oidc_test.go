package auth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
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
	server := NewServer(store, ServerOptions{DesktopClientID: client, DesktopJWT: testDesktopJWTConfig(t)})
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
}
