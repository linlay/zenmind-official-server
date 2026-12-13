package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPasswordPolicy(t *testing.T) {
	for p, want := range map[string]bool{
		"abcdefg1": false, "abcdefgh1": true, "abcdefghI": true, "ABCDEFGHI": false, "abcdefghi": false,
		"123456789": false, "12345678!": true, "ABCDEFGH+": true, "abcdefgh。": true, "abcdefghi ": false,
		"abcdefgh🙂": false, strings.Repeat("a", 127) + "1": true, strings.Repeat("a", 128) + "1": false,
	} {
		if validPassword(p) != want {
			t.Errorf("unexpected password policy for %q", p)
		}
	}
}

func TestPasswordLifecycle(t *testing.T) {
	handler, store, mailer := testHandlerWithMailer(t)
	checkPasswordLifecycle(t, handler, store, mailer)
}

func checkPasswordLifecycle(t *testing.T, h http.Handler, store Store, mailer *fakeMailer) {
	ctx := context.Background()
	email := "member@example.com"
	var cookie *http.Cookie
	var csrf string
	call := func(path, body string, status int) *httptest.ResponseRecorder {
		t.Helper()
		method := "POST"
		if body == "" {
			method = "GET"
		}
		req := httptest.NewRequest(method, "/api/auth/"+path, strings.NewReader(body))
		if cookie != nil {
			req.AddCookie(cookie)
		}
		req.Header.Set("X-CSRF-Token", csrf)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != status {
			t.Fatalf("%s: %d, expected %d: %s", path, rec.Code, status, rec.Body.String())
		}
		return rec
	}
	send := func(purpose string) {
		t.Helper()
		call("email-code/start", `{"email":"`+email+`","purpose":"`+purpose+`"}`, 200)
	}
	body := func(p string) string {
		return `{"email":"` + email + `","password":"` + p + `","code":"` + mailer.code + `"}`
	}
	getCSRF := func() {
		var data struct {
			Token string `json:"csrfToken"`
		}
		if err := json.Unmarshal(call("csrf", "", 200).Body.Bytes(), &data); err != nil {
			t.Fatal(err)
		}
		csrf = data.Token
	}
	send("register")
	call("email-code/verify", body("abcdefgh1"), 401)
	call("password/register", body("abcdefg1"), 400)
	cookie = call("password/register", body("abcdefgh1"), 200).Result().Cookies()[0]
	call("password/register", body("abcdefgh1"), 400)
	if !strings.Contains(call("me", "", 200).Body.String(), `"hasPassword":true`) {
		t.Fatal("missing password flag")
	}
	user, err := store.FindPasswordUser(ctx, email)
	if err != nil || !strings.HasPrefix(user.PasswordHash, hashPrefix) {
		t.Fatal("missing password hash", err)
	}
	same, err := store.UpsertEmailCodeUser(ctx, email, "")
	if err != nil || same.ID != user.ID {
		t.Fatal("email identity mismatch", err)
	}
	call("password/change", body("abcdefgh2"), 403)
	getCSRF()
	call("password/change", body("abcdefgh2"), 401)
	call("password/change", `{"email":"member@example.com","currentPassword":"abcdefgh1","password":"abcdefgh2"}`, 200)
	call("me", "", 401)
	call("password/login", body("abcdefgh1"), 401)
	cookie = call("password/login", body("abcdefgh2"), 200).Result().Cookies()[0]
	send("reset")
	call("password/reset", body("12345678!"), 200)
	call("me", "", 401)
	call("password/login", body("abcdefgh2"), 401)
	call("password/login", body("12345678!"), 200)
	send("register")
	call("password/register", body("abcdefgh3"), 409)

	email = "google@example.com"
	google, err := store.UpsertGoogleUser(ctx, GoogleIdentity{Subject: "password-google", Email: email, EmailVerified: true, Name: "Test"}, "")
	if err != nil {
		t.Fatal(err)
	}
	send("login")
	cookie = call("email-code/verify", body(""), 200).Result().Cookies()[0]
	getCSRF()
	send("set")
	call("password/set", body("ABCDEFGH+"), 200)
	call("password/login", body("ABCDEFGH+"), 200)
	linked, err := store.FindPasswordUser(ctx, email)
	if err != nil || linked.ID != google.ID || linked.AuthProvider != "google" {
		t.Fatal("Google identity changed", err)
	}

	email = "admin@zenmind.cc"
	send("reset")
	call("password/reset", body("abcdefgh1"), 409)
	call("password/login", body("correct-password"), 401)
	call("login", body("correct-password"), 200)
}
