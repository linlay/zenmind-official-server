package auth

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestLegacyServiceTokenUsesActiveAccountWithoutWebSession(t *testing.T) {
	store := newMemoryStore()
	store.users[6] = User{ID: 6, Enabled: true}
	store.users[7] = User{ID: 7}
	public, err := store.PublicSubjectForUser(t.Context(), 6)
	if err != nil {
		t.Fatal(err)
	}
	cfg := testDesktopJWTConfig(t)
	cfg.Audiences = []string{"extra", "example-services"}
	cfg.ServiceAudience = "example-services"
	const botID = "f9be00af-121f-4b16-9782-a80b8c1c43ab"
	const serviceToken = "test-model-service-credential"
	for _, tc := range []struct {
		name, subject, bot, credential string
		public                         bool
		status                         int
	}{
		{"legacy owner", "user:6", botID, serviceToken, false, http.StatusOK},
		{"public owner", public, botID, serviceToken, true, http.StatusOK},
		{"existing legacy binding", "user:6", botID, serviceToken, true, http.StatusOK},
		{"disabled account", "user:7", botID, serviceToken, false, http.StatusForbidden},
		{"unknown account", "user:8", botID, serviceToken, false, http.StatusForbidden},
		{"noncanonical subject", "user:06", botID, serviceToken, true, http.StatusForbidden},
		{"invalid Bot", "user:6", "arbitrary", serviceToken, false, http.StatusBadRequest},
		{"missing service credential", "user:6", botID, "", false, http.StatusUnauthorized},
		{"session status credential", "user:6", botID, "web-service-credential", false, http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg.UsePublicSubject = tc.public
			server := NewServer(store, ServerOptions{OfflineAccessTTL: 12 * time.Minute, LegacyServiceToken: serviceToken, DesktopJWT: cfg})
			input, _ := json.Marshal(map[string]string{"sub": tc.subject, "bot_id": tc.bot})
			req := httptest.NewRequest(http.MethodPost, "/api/auth/bot-model-token", bytes.NewReader(input))
			req.Header.Set("Authorization", "Bearer "+tc.credential)
			rec := httptest.NewRecorder()
			server.Routes().ServeHTTP(rec, req)
			if rec.Code != tc.status || rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
			}
			if tc.status != http.StatusOK {
				return
			}
			var out struct {
				AccessToken string `json:"access_token"`
				ExpiresIn   int    `json:"expires_in"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.ExpiresIn != 720 {
				t.Fatalf("unexpected token response: %v", err)
			}
			claims := jwt.MapClaims{}
			_, err := jwt.ParseWithClaims(out.AccessToken, claims, func(*jwt.Token) (any, error) {
				return &server.identitySigner.privateKey.PublicKey, nil
			}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer(cfg.Issuer), jwt.WithExpirationRequired())
			if err != nil {
				t.Fatalf("verify model token: %v", err)
			}
			audience, _ := claims.GetAudience()
			if !slices.Equal(audience, []string{"example-services"}) || claims["scope"] != "models:invoke" ||
				claims["sub"] != tc.subject || claims["bot_id"] != tc.bot {
				t.Fatal("unexpected token claims")
			}
		})
	}
}
