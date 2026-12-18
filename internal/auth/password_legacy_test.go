package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestPasswordLegacyAuthentikMySQL(t *testing.T) {
	dsn := os.Getenv("TEST_DESKTOP_OIDC_MYSQL_DSN")
	if dsn == "" {
		t.Skip("requires test MySQL")
	}
	ctx := context.Background()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	db, err := OpenMySQL(ctx, dsn)
	check(err)
	defer db.Close()
	check(db.EnsureSchema(ctx))
	email := fmt.Sprintf("legacy-%d@example.com", time.Now().UnixNano())
	owner, err := db.UpsertGoogleUser(ctx, GoogleIdentity{Subject: email, Email: email, EmailVerified: true}, "")
	check(err)
	defer db.db.ExecContext(ctx, "DELETE FROM auth_user WHERE EMAIL_=?", email)
	_, err = db.UpsertEmailCodeUser(ctx, email, "")
	check(err)
	legacy, err := db.UpsertAuthentikUser(ctx, AuthentikIdentity{Subject: email, Email: email}, "")
	check(err)
	conflict := func(err error) {
		t.Helper()
		if !errors.Is(err, errPasswordConflict) {
			t.Fatalf("expected conflict, got %v", err)
		}
	}
	_, err = db.SavePassword(ctx, legacy, "wrong")
	conflict(err)
	_, err = db.UpsertGoogleUser(ctx, GoogleIdentity{Subject: "other-" + email, Email: email, EmailVerified: true}, "")
	conflict(err)
	srv := NewServer(db, ServerOptions{Login: testLogin, Mailer: &fakeMailer{}, CookieName: "test_session", DesktopJWT: testDesktopJWTConfig(t)})
	routes := srv.Routes()
	profile := func(id int64) string {
		t.Helper()
		req := httptest.NewRequest("GET", "/api/auth/me", nil)
		token, _, expires, err := srv.createSession(req, id)
		check(err)
		req.AddCookie(srv.sessionCookie(token, expires))
		rec := httptest.NewRecorder()
		routes.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("profile status %d", rec.Code)
		}
		return rec.Body.String()
	}
	for _, hash := range []string{"", "first", "changed"} {
		if hash != "" {
			owner, err = db.SavePassword(ctx, owner, hash)
			check(err)
		}
		if !strings.Contains(profile(owner.ID), fmt.Sprintf(`"hasPassword":%t`, hash != "")) || strings.Contains(profile(legacy.ID), `"hasPassword"`) {
			t.Fatal("unexpected profile password status")
		}
		got, err := db.FindPasswordUser(ctx, email)
		check(err)
		if got.ID != owner.ID || got.PasswordHash != hash {
			t.Fatal("incorrect password owner or state")
		}
	}
	for _, q := range []string{
		"UPDATE auth_identity SET EMAIL_VERIFIED_=0 WHERE PROVIDER_='email_code' AND USER_ID_=?",
		"UPDATE auth_identity SET EMAIL_='other@example.com' WHERE PROVIDER_='email_code' AND USER_ID_=?",
		"UPDATE auth_user SET ENABLED_=0 WHERE ID_=?",
		"UPDATE auth_user SET ROLE_='admin' WHERE ID_=?",
		"UPDATE auth_identity SET USER_ID_=? WHERE USER_ID_=? AND PROVIDER_='google'",
		"UPDATE auth_local_credential SET USER_ID_=? WHERE USER_ID_=?",
	} {
		tx, err := db.db.BeginTx(ctx, nil)
		check(err)
		args := []any{owner.ID}
		if strings.Count(q, "?") == 2 {
			args = []any{legacy.ID, owner.ID}
		}
		_, err = tx.ExecContext(ctx, q, args...)
		if err == nil {
			_, err = passwordAccount(ctx, tx, email, writePassword)
		}
		check(tx.Rollback())
		conflict(err)
	}
	_, err = db.UpsertAuthentikUser(ctx, AuthentikIdentity{Subject: "another-" + email, Email: email}, "")
	check(err)
	_, err = db.FindPasswordUser(ctx, email)
	conflict(err)
}
