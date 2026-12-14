package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestOIDCClientsFromEnvLoadsShippedYAML(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("OIDC_CLIENT_CONFIG_DIR", dir)
	t.Setenv("DESKTOP_OIDC_CLIENT_ID", "obsolete-desktop")
	t.Setenv("DESKTOP_OIDC_ID_TOKEN_TTL", "1h")
	t.Setenv("WEB_OIDC_CLIENT_ID", "obsolete-web")
	t.Setenv("WEB_OIDC_ID_TOKEN_TTL", "1h")

	sampleDir := filepath.Join("..", "..", "configs", "oidc", "clients")
	desktop, err := os.ReadFile(filepath.Join(sampleDir, "desktop.yml"))
	if err != nil {
		t.Fatal(err)
	}
	web, err := os.ReadFile(filepath.Join(sampleDir, "bot-gateway-web.yml"))
	if err != nil {
		t.Fatal(err)
	}
	writeOIDCFixture(t, dir, "desktop.yml", string(desktop))
	writeOIDCFixture(t, dir, "bot-gateway-web.yml", string(web))

	clients, err := OIDCClientsFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if clients.DesktopClientID != "zenmind-desktop" || clients.DesktopIDTokenTTL != 24*time.Hour || clients.Web.ClientID != "" {
		t.Fatal("unexpected Desktop configuration or enabled web client")
	}

	writeOIDCFixture(t, dir, "bot-gateway-web.yml", strings.Replace(string(web), "enabled: false", "enabled: true", 1)+"\nmodel_grant_token_file: grant.key\n")
	clients, err = OIDCClientsFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	want := WebOIDCRegistration{
		ClientID:              "zenmind-gateway",
		IDTokenTTL:            36 * time.Hour,
		RedirectURL:           "https://bot.zeroer.net/auth/oidc/callback",
		OfflineGrantTokenFile: filepath.Join(dir, "grant.key"),
		StatusTokenFile:       filepath.Join(dir, "..", "..", "secrets", "gateway-session-status.key"),
	}
	codeTTL, accessTTL := 2*time.Minute, 5*time.Minute
	want.Policy = TokenPolicy{AllowedScopes: []string{"openid", "email"}, GrantTypes: []string{"authorization_code", "refresh_token"}, CodeTTL: &codeTTL, AccessTTL: &accessTTL}
	if !reflect.DeepEqual(clients.Web, want) {
		t.Fatalf("unexpected web registration: %+v", clients.Web)
	}
}

func TestOIDCClientsFromEnvUsesCompleteLegacyRegistration(t *testing.T) {
	t.Setenv("OIDC_CLIENT_CONFIG_DIR", "")
	t.Setenv("DESKTOP_OIDC_CLIENT_ID", " native ")
	t.Setenv("WEB_OIDC_CLIENT_ID", "")
	t.Setenv("WEB_OIDC_REDIRECT_URI", "")
	t.Setenv("OIDC_SESSION_STATUS_TOKEN_FILE", "")
	t.Setenv("SSO_GATEWAY_CLIENT_ID", "legacy-gateway")
	t.Setenv("SSO_GATEWAY_REDIRECT_URL", "https://legacy.example.test/callback")
	t.Setenv("SSO_GATEWAY_STATUS_TOKEN_FILE", "legacy.key")

	clients, err := OIDCClientsFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if clients.DesktopClientID != "native" || clients.Web.ClientID != "legacy-gateway" ||
		clients.Web.RedirectURL != "https://legacy.example.test/callback" || clients.Web.StatusTokenFile != "legacy.key" {
		t.Fatal("legacy environment registration was not loaded")
	}

	t.Setenv("WEB_OIDC_CLIENT_ID", "current-gateway")
	clients, err = OIDCClientsFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if clients.Web.ClientID != "current-gateway" || clients.Web.RedirectURL != "" || clients.Web.StatusTokenFile != "" {
		t.Fatal("modern registration unexpectedly used legacy settings")
	}
}

func TestOIDCClientsFromEnvRejectsInvalidYAML(t *testing.T) {
	t.Setenv("DESKTOP_OIDC_CLIENT_ID", "environment-client")
	for _, tc := range []struct {
		name, contents, want string
	}{
		{name: "missing", want: "desktop.yml"},
		{name: "unknown field", contents: "client_id: desktop\nid_token_tll: 24h\n", want: "id_token_tll"},
		{name: "invalid duration", contents: "client_id: desktop\nid_token_ttl: invalid\n", want: "desktop.yml"},
		{name: "fractional seconds", contents: "client_id: desktop\nid_token_ttl: 1500ms\n", want: "id_token_ttl"},
		{name: "missing ID", contents: "id_token_ttl: 24h\n", want: "client_id"},
		{name: "multiple documents", contents: "client_id: desktop\n---\nclient_id: other\n", want: "single YAML document"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("OIDC_CLIENT_CONFIG_DIR", dir)
			if tc.contents != "" {
				writeOIDCFixture(t, dir, "desktop.yml", tc.contents)
			}
			if _, err := OIDCClientsFromEnv(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected configuration error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func writeOIDCFixture(t *testing.T, dir, name, contents string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestOfflineClientPolicy(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("OIDC_CLIENT_CONFIG_DIR", dir)
	writeOIDCFixture(t, dir, "desktop.yml", "client_id: native\n")
	write := func(extra string) (OIDCClients, error) {
		writeOIDCFixture(t, dir, "bot-gateway-web.yml", "client_id: client-a\nenabled: true\n"+extra)
		return OIDCClientsFromEnv()
	}
	example := `grant_types: [authorization_code, refresh_token, urn:ietf:params:oauth:grant-type:token-exchange]
offline_grant_token_file: offline.key
refresh_token_ttl: 72h
token_exchange:
  scope: tasks:execute
  audience: service-a
  access_token_ttl: 17m
  refresh_token_ttl: 720h
`
	clients, err := write(example)
	if err != nil {
		t.Fatal(err)
	}
	p := clients.Web.Policy
	if p.Exchange == nil || *p.Exchange.AccessTTL != 17*time.Minute || *p.Exchange.RefreshTTL != 720*time.Hour || *p.RefreshTTL != 72*time.Hour || !p.Allows(TokenExchangeGrant) || clients.Web.OfflineGrantTokenFile != filepath.Join(dir, "offline.key") {
		t.Fatal("policy not loaded")
	}
	for _, bad := range []string{
		"allowed_scopes: [openid, profile]\n", "service_scopes: [market]\n", "access_token_ttl: 0s\n", "grant_types: []\n", "grant_types: [password]\n",
		strings.Replace(example, "720h", "-1s", 1),
		strings.Replace(example, "offline_grant_token_file: offline.key", "", 1),
		strings.Replace(example, ", urn:ietf:params:oauth:grant-type:token-exchange", "", 1),
		strings.Replace(example, "service-a", "service-a,other", 1),
	} {
		if _, err = write(bad); err == nil {
			t.Fatalf("invalid policy accepted: %s", bad)
		}
	}
}
