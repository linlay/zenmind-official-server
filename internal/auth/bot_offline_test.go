package auth

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestBotOfflineMySQL(t *testing.T) {
	dsn := os.Getenv("TEST_DESKTOP_OIDC_MYSQL_DSN")
	if dsn == "" {
		t.Skip("requires a disposable MySQL database")
	}
	ctx := t.Context()
	db, err := OpenMySQL(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.EnsureSchema(ctx); err != nil {
		t.Fatal(err)
	}
	user, err := db.UpsertEmailCodeUser(ctx, uuid.NewString()+"@example.test", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	web := &WebOIDCClient{ClientID: "gateway", ModelGrantToken: uuid.NewString(), StatusToken: uuid.NewString()}
	s := NewServer(db, ServerOptions{WebOIDCClient: web, DesktopJWT: testDesktopJWTConfig(t)})
	handler := s.Routes()
	now := time.Now().UTC()
	s.now = func() time.Time { return now }
	session, _, _, err := s.createSession(httptest.NewRequest("GET", "/", nil), user.ID)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := s.jwtSubject(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	bot, grant := uuid.NewString(), uuid.NewString()
	secret := func() string {
		x, err := randomToken()
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	initial, next, third := secret(), secret(), secret()
	send := func(action, key string, data map[string]string, status int) {
		t.Helper()
		body, _ := json.Marshal(data)
		req := httptest.NewRequest("POST", "/api/auth/bot-model-grant"+action, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+key)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != status || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s HTTP %d, want %d", action, w.Code, status)
		}
	}
	create := map[string]string{"grant_id": grant, "bot_id": bot, "sub": sub, "sid": tokenHash(session), "refresh_hash": tokenHash(initial)}
	send("", web.StatusToken, create, 401)
	create["sub"] = "other-owner"
	send("", web.ModelGrantToken, create, 403)
	create["sub"] = sub
	send("", web.ModelGrantToken, create, 200)
	if err := db.RevokeSession(ctx, tokenHash(session)); err != nil {
		t.Fatal(err)
	}
	now = now.AddDate(20, 0, 0)
	send("", web.ModelGrantToken, create, 403)
	change := map[string]string{"grant_id": grant, "bot_id": bot, "sub": sub, "refresh_token": initial, "next_refresh_token": next}
	change["bot_id"] = uuid.NewString()
	send("/refresh", web.ModelGrantToken, change, 403)
	change["bot_id"] = bot
	change["sub"] = "other-owner"
	send("/refresh", web.ModelGrantToken, change, 403)
	change["sub"] = sub
	send("/refresh", web.ModelGrantToken, change, 200)
	send("/refresh", web.ModelGrantToken, change, 200) // replay with the current successor proves possession
	change["next_refresh_token"] = third
	send("/refresh", web.ModelGrantToken, change, 403)
	change["refresh_token"] = next
	send("/refresh", web.ModelGrantToken, change, 200)
	status := map[string]string{"grant_id": grant, "bot_id": bot, "sub": sub}
	if _, err := db.db.ExecContext(ctx, "UPDATE auth_user SET ENABLED_=0 WHERE ID_=?", user.ID); err != nil {
		t.Fatal(err)
	}
	send("/status", web.ModelGrantToken, status, 403)
	change["refresh_token"], change["next_refresh_token"] = third, secret()
	send("/refresh", web.ModelGrantToken, change, 403)
	if _, err := db.db.ExecContext(ctx, "UPDATE auth_user SET ENABLED_=1 WHERE ID_=?", user.ID); err != nil {
		t.Fatal(err)
	}
	send("/status", web.ModelGrantToken, status, 204)
	send("/revoke", web.ModelGrantToken, status, 204)
	send("/refresh", web.ModelGrantToken, change, 403)
	send("/status", web.ModelGrantToken, status, 403)
	session, _, _, err = s.createSession(httptest.NewRequest(http.MethodGet, "/", nil), user.ID)
	if err != nil {
		t.Fatal(err)
	}
	create["sid"] = tokenHash(session)
	send("", web.ModelGrantToken, create, 403) // delayed enrollment cannot resurrect the tombstone
	t.Log("renewed 20 years after logout, then rejected retired, disabled and revoked credentials")
}
