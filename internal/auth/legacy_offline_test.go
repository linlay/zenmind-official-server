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

	"github.com/google/uuid"
	"github.com/linlay/zenmind-official-server/internal/config"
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

func TestRetiredGrantEndpoints(t *testing.T) {
	server := NewServer(newMemoryStore(), ServerOptions{}).Routes()
	for _, path := range []string{"/api/auth/bot-model-grant", "/api/auth/bot-model-grant/refresh", "/api/auth/bot-model-grant/status", "/api/auth/bot-model-grant/revoke", "/api/auth/bot-model-token"} {
		rec := httptest.NewRecorder()
		server.ServeHTTP(rec, httptest.NewRequest("POST", path, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s is still registered: %d", path, rec.Code)
		}
	}
}

func TestRejectUnboundOfflineGrantMySQL(t *testing.T) {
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
	c := fixtureClient("renamed", "web")
	c.OfflineGrantToken = uuid.NewString()
	c.Policy = config.TokenPolicy{GrantTypes: []string{"refresh_token", config.TokenExchangeGrant}, Exchange: &config.ExchangePolicy{Scope: "models:invoke", Audience: "zenmind-services"}}
	server := NewServer(db, ServerOptions{OIDCClients: map[string]*OIDCClient{c.ClientID: c}, DesktopJWT: testDesktopJWTConfig(t)})
	handler := server.Routes()
	sub, err := server.jwtSubject(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	grant, binding := uuid.NewString(), uuid.NewString()
	current, err := randomToken()
	if err != nil {
		t.Fatal(err)
	}
	next, err := randomToken()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, "INSERT INTO auth_bot_model_grant (GRANT_ID_,BOT_ID_,USER_ID_,SUBJECT_,REFRESH_HASH_) VALUES (?,?,?,?,?)", grant, binding, user.ID, sub, tokenHash(current)); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"grant_type": {"refresh_token"}, "client_id": {c.ClientID}, "grant_id": {grant}, "sub": {sub}, "refresh_token": {current}, "next_refresh_token": {next}}
	req := httptest.NewRequest("POST", "/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Bearer "+c.OfflineGrantToken)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "invalid_grant") {
		t.Fatal("unbound refresh accepted", rec.Code, rec.Body.String())
	}
	for _, tc := range []struct {
		action string
		want   int
	}{{"status", 403}, {"revoke", 204}} {
		data, _ := json.Marshal(map[string]string{"client_id": c.ClientID, "sub": sub, "grant_id": grant})
		req := httptest.NewRequest("POST", "/api/auth/grants/"+tc.action, bytes.NewReader(data))
		req.Header.Set("Authorization", "Bearer "+c.OfflineGrantToken)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Fatal(tc.action, rec.Code)
		}
	}
	var hash string
	if err := db.db.QueryRowContext(ctx, "SELECT REFRESH_HASH_ FROM auth_bot_model_grant WHERE GRANT_ID_=? AND BOT_ID_=?", grant, binding).Scan(&hash); err != nil || hash != tokenHash(current) {
		t.Fatal("unbound row was changed", err)
	}
}
