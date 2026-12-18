package auth

import (
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/linlay/zenmind-official-server/internal/config"
)

func fixtureClient(id, kind string) *OIDCClient {
	return &OIDCClient{OIDCRegistration: config.OIDCRegistration{ClientID: id, ClientType: kind, Enabled: true}}
}

func TestWebOIDCRegistrations(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	status := strings.Repeat("s", 32)
	grant := strings.Repeat("g", 32)
	primary := config.OIDCRegistration{ClientType: "web", ClientID: "original", RedirectURL: "https://example.test/callback",
		StatusTokenFile: write("status.key", status), OfflineGrantTokenFile: write("grant.key", grant)}
	second := config.OIDCRegistration{ClientType: "web", ClientID: "second", RedirectURL: "http://127.0.0.1:39111/callback",
		StatusTokenFile: write("second.key", strings.Repeat("b", 32)), LoopbackOnly: true, RequireLoginCredential: true}
	load := func(reg config.OIDCRegistration) (map[string]*OIDCClient, error) {
		return LoadOIDCClients([]config.OIDCRegistration{{ClientType: "native", ClientID: "native"}, primary, reg})
	}
	if clients, err := load(second); err != nil || len(clients) != 3 || !clients[second.ClientID].RequireLoginCredential {
		t.Fatal("expected isolated registrations", err)
	}
	for _, change := range []func(*config.OIDCRegistration){
		func(c *config.OIDCRegistration) { c.ClientID = "native" },
		func(c *config.OIDCRegistration) { c.RequireLoginCredential = false },
		func(c *config.OIDCRegistration) { c.RedirectURL = "http://127.0.0.1:65536/callback" },
		func(c *config.OIDCRegistration) { c.ClientID = primary.ClientID },
		func(c *config.OIDCRegistration) { c.LoopbackOnly = false; c.RedirectURL = primary.RedirectURL },
		func(c *config.OIDCRegistration) { c.RedirectURL = "https://elsewhere.test:443/callback" },
		func(c *config.OIDCRegistration) { c.RedirectURL = "http://127.0.0.1/callback" },
		func(c *config.OIDCRegistration) {
			c.LoopbackOnly = false
			c.RedirectURL = "http://elsewhere.test/callback"
		},
		func(c *config.OIDCRegistration) { c.StatusTokenFile = primary.StatusTokenFile },
		func(c *config.OIDCRegistration) { c.StatusTokenFile = primary.OfflineGrantTokenFile },
		func(c *config.OIDCRegistration) { c.OfflineGrantTokenFile = c.StatusTokenFile },
		func(c *config.OIDCRegistration) { c.OfflineGrantTokenFile = primary.OfflineGrantTokenFile },
		func(c *config.OIDCRegistration) { c.OfflineGrantTokenFile = primary.StatusTokenFile },
	} {
		reg := second
		change(&reg)
		if _, err := load(reg); err == nil {
			t.Fatal("accepted invalid registration", reg)
		}
		reg.Optional = true
		if clients, err := load(reg); err != nil || len(clients) != 2 || clients[primary.ClientID] == nil {
			t.Fatal("optional registration affected existing clients", err)
		}
	}
}

func TestAddWebClientWithYAMLOnly(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("OIDC_CLIENT_CONFIG_DIR", dir)
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("any-name.yml", "enabled: true\nclient_type: native\nclient_id: native\n")
	write("disabled.yml", "enabled: false\n")
	write(".ignored.yml", "invalid: true\n")
	write("backup.yml.bak", "invalid: true\n")
	for _, id := range []string{"alpha", "beta"} {
		write(id+".key", strings.Repeat(id, 12))
		write(id+".yml", fmt.Sprintf("enabled: true\nclient_type: web\nclient_id: %s\nredirect_uri: https://%s.example.test/cb\nsession_status_token_file: %s.key\n", id, id, id))
	}
	write("gamma.key", strings.Repeat("gamma", 12))
	write("offline.key", strings.Repeat("o", 32))
	const settings = "client_type: web\nloopback_only: true\nrequire_login_credential: true\nclient_id: gamma\nredirect_uri: http://127.0.0.1:34987/oidc\nsession_status_token_file: gamma.key\nid_token_ttl: 23m\noffline_grant_token_file: offline.key\ngrant_types: [authorization_code, refresh_token, " + config.TokenExchangeGrant + "]\ntoken_exchange: {scope: 'reports:read', audience: example-api, access_token_ttl: 7m}\n"
	for _, enabled := range []bool{false, true, false} {
		write("extra.yaml", fmt.Sprintf("enabled: %t\n", enabled)+settings)
		cfg, err := config.LoadOIDCRegistrations()
		if err != nil {
			t.Fatal(err)
		}
		clients, err := LoadOIDCClients(cfg)
		if err != nil {
			t.Fatal(err)
		}
		server := NewServer(newMemoryStore(), ServerOptions{OIDCClients: clients, DesktopJWT: testDesktopJWTConfig(t)})
		if !server.registeredRedirect("alpha", "https://alpha.example.test/cb") || !server.registeredRedirect("beta", "https://beta.example.test/cb") ||
			server.registeredRedirect("gamma", "http://127.0.0.1:34987/oidc") != enabled ||
			server.registeredRedirect("alpha", "http://127.0.0.1:34987/oidc") || server.registeredRedirect("gamma", "https://alpha.example.test/cb") ||
			server.registeredRedirect("gamma", "http://127.0.0.1:34987/oidc/") {
			t.Fatal("incorrect callback isolation")
		}
		status := func(token string) int {
			req := httptest.NewRequest("POST", "/api/auth/session-status", strings.NewReader("{}"))
			req.Header.Set("Authorization", "Bearer "+token)
			w := httptest.NewRecorder()
			server.oidcSessionStatus(w, req)
			return w.Code
		}
		if status(strings.Repeat("alpha", 12)) != 400 || status("wrong") != 401 || (status(strings.Repeat("gamma", 12)) == 400) != enabled || status(strings.Repeat("o", 32)) != 401 {
			t.Fatal("incorrect session status credential switch")
		}
		metadata := map[string]any{}
		server.addClientMetadata(metadata, "https://issuer.test")
		if slices.Contains(metadata["scopes_supported"].([]string), "reports:read") != enabled || slices.Contains(metadata["grant_types_supported"].([]string), config.TokenExchangeGrant) != enabled {
			t.Fatal("incorrect discovery metadata")
		}
		if !enabled {
			continue
		}
		c := server.oidcClients["gamma"]
		if c.IDTokenTTL == nil || *c.IDTokenTTL != 23*time.Minute || !c.RequireLoginCredential {
			t.Fatal("incorrect third client policy")
		}
		scope, audience, ttl := server.exchangePolicy(c.ClientID)
		if scope != "reports:read" || audience != "example-api" || ttl != 7*time.Minute {
			t.Fatal("exchange policy ignored")
		}
		req := httptest.NewRequest("POST", "/oauth2/token", nil)
		req.Header.Set("Authorization", "Bearer "+strings.Repeat("o", 32))
		if server.authenticateOfflineClient(httptest.NewRecorder(), req) != c || server.authenticateLoginClient(httptest.NewRecorder(), req, c.ClientID) {
			t.Fatal("incorrect exchange credential isolation")
		}
	}
}
