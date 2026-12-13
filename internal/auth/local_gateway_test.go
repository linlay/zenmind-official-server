package auth

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLocalGatewayRegistration(t *testing.T) {
	primary := &WebOIDCClient{ClientID: "fixture-primary", RedirectURL: "https://bot.example.test/auth/oidc/callback", StatusToken: strings.Repeat("p", 32)}
	file := filepath.Join(t.TempDir(), "local.key")
	secret := strings.Repeat("l", 32)
	if err := os.WriteFile(file, []byte(secret), 0600); err != nil {
		t.Fatal(err)
	}
	const id, callback = "fixture-secondary", "http://127.0.0.1:39111/fixture/callback"
	local, err := LoadLocalGateway(id, callback, file, "desktop", primary, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadLocalGateway(id, "https://example.test:443/callback", file, "desktop", primary, ""); err == nil {
		t.Fatal("accepted non-loopback callback")
	}
	if _, err := LoadLocalGateway(id, callback, file, local.ClientID, primary, ""); err == nil {
		t.Fatal("accepted duplicate desktop ID")
	}
	if _, err := LoadLocalGateway(id, callback, file, "desktop", primary, secret); err == nil {
		t.Fatal("accepted model credential")
	}
	duplicate := *primary
	duplicate.StatusToken = secret
	if _, err := LoadLocalGateway(id, callback, file, "desktop", &duplicate, ""); err == nil {
		t.Fatal("accepted primary credential")
	}
	for _, enabled := range []bool{false, true, false} {
		server := &Server{webOIDCClient: primary}
		if enabled {
			server.localGateway = local
		}
		if !server.registeredRedirect(primary.ClientID, primary.RedirectURL) || server.registeredRedirect(local.ClientID, local.RedirectURL) != enabled ||
			server.registeredRedirect(primary.ClientID, local.RedirectURL) || server.registeredRedirect(local.ClientID, primary.RedirectURL) ||
			server.registeredRedirect(local.ClientID, local.RedirectURL+"/") {
			t.Fatal("incorrect callback isolation")
		}
		status := func(token string) int {
			req := httptest.NewRequest("POST", "/api/auth/session-status", strings.NewReader("{}"))
			req.Header.Set("Authorization", "Bearer "+token)
			record := httptest.NewRecorder()
			server.oidcSessionStatus(record, req)
			return record.Code
		}
		if status(primary.StatusToken) != 400 || status("wrong") != 401 || (status(secret) == 400) != enabled {
			t.Fatal("incorrect credential switch")
		}
	}
}
