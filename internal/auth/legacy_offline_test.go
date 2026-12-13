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

	"github.com/google/uuid"
)

// Each ID names one explicit consent. A NULL hash is a revocation tombstone:
// a late first-grant request cannot recreate a grant after its Bot was deleted.
const botOfflineSchema = `CREATE TABLE IF NOT EXISTS auth_bot_model_grant (
	GRANT_ID_ CHAR(36) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
	BOT_ID_ CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
	USER_ID_ BIGINT UNSIGNED NULL,
	SUBJECT_ VARBINARY(255) NULL,
	REFRESH_HASH_ CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
	CREATED_AT_ DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
	FOREIGN KEY (USER_ID_) REFERENCES auth_user(ID_) ON DELETE CASCADE
) ENGINE=InnoDB`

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
	if _, err := db.db.ExecContext(ctx, botOfflineSchema); err != nil {
		t.Fatal(err)
	}
	if err := db.CheckOfflineGrantSchema(ctx); err != nil {
		t.Fatal(err)
	}
	user, err := db.UpsertEmailCodeUser(ctx, uuid.NewString()+"@example.test", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	web := &WebOIDCClient{ClientID: "gateway", OfflineGrantToken: uuid.NewString(), StatusToken: uuid.NewString()}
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
		if status == 200 {
			var out struct {
				TTL int `json:"expires_in"`
			}
			if json.Unmarshal(w.Body.Bytes(), &out) != nil || out.TTL != 1800 {
				t.Fatal("incorrect grant lifetime")
			}
		}
	}
	create := map[string]string{"grant_id": grant, "bot_id": bot, "sub": sub, "sid": tokenHash(session), "refresh_hash": tokenHash(initial)}
	send("", web.StatusToken, create, 401)
	create["sub"] = "other-owner"
	send("", web.OfflineGrantToken, create, 403)
	create["sub"] = sub
	send("", web.OfflineGrantToken, create, 200)
	if err := db.RevokeSession(ctx, tokenHash(session)); err != nil {
		t.Fatal(err)
	}
	now = now.AddDate(20, 0, 0)
	send("", web.OfflineGrantToken, create, 403)
	change := map[string]string{"grant_id": grant, "bot_id": bot, "sub": sub, "refresh_token": initial, "next_refresh_token": next}
	change["bot_id"] = uuid.NewString()
	send("/refresh", web.OfflineGrantToken, change, 403)
	change["bot_id"] = bot
	change["sub"] = "other-owner"
	send("/refresh", web.OfflineGrantToken, change, 403)
	change["sub"] = sub
	send("/refresh", web.OfflineGrantToken, change, 200)
	// An in-flight legacy rotation can be retried through the new token endpoint
	// without a resource identifier or an active login session.
	form := url.Values{"client_id": {web.ClientID}, "grant_type": {"refresh_token"}, "grant_id": {grant}, "sub": {sub}, "refresh_token": {initial}, "next_refresh_token": {next}}
	req := httptest.NewRequest("POST", "/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Bearer "+web.OfflineGrantToken)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	var reply struct {
		Token string `json:"access_token"`
	}
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &reply) != nil {
		t.Fatal("legacy refresh migration failed", rec.Code)
	}
	claims := decodeTestJWTClaims(t, reply.Token)
	if claims["bot_id"] != nil || claims["grant_id"] != grant || claims["client_id"] != web.ClientID {
		t.Fatal("legacy identity leaked")
	}
	send("/refresh", web.OfflineGrantToken, change, 200) // replay with the current successor proves possession
	change["next_refresh_token"] = third
	send("/refresh", web.OfflineGrantToken, change, 403)
	change["refresh_token"] = next
	send("/refresh", web.OfflineGrantToken, change, 200)
	status := map[string]string{"grant_id": grant, "bot_id": bot, "sub": sub}
	if _, err := db.db.ExecContext(ctx, "UPDATE auth_user SET ENABLED_=0 WHERE ID_=?", user.ID); err != nil {
		t.Fatal(err)
	}
	send("/status", web.OfflineGrantToken, status, 403)
	change["refresh_token"], change["next_refresh_token"] = third, secret()
	send("/refresh", web.OfflineGrantToken, change, 403)
	if _, err := db.db.ExecContext(ctx, "UPDATE auth_user SET ENABLED_=1 WHERE ID_=?", user.ID); err != nil {
		t.Fatal(err)
	}
	send("/status", web.OfflineGrantToken, status, 204)
	send("/revoke", web.OfflineGrantToken, status, 204)
	send("/refresh", web.OfflineGrantToken, change, 403)
	send("/status", web.OfflineGrantToken, status, 403)
	session, _, _, err = s.createSession(httptest.NewRequest(http.MethodGet, "/", nil), user.ID)
	if err != nil {
		t.Fatal(err)
	}
	create["sid"] = tokenHash(session)
	send("", web.OfflineGrantToken, create, 403) // delayed enrollment cannot resurrect the tombstone
	t.Log("renewed 20 years after logout, then rejected retired, disabled and revoked credentials")
}
