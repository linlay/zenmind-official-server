package config

import (
	"os"
	"path/filepath"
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

	writeOIDCFixture(t, dir, "bot-gateway-web.yml", strings.Replace(string(web), "enabled: false", "enabled: true", 1))
	clients, err = OIDCClientsFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	want := WebOIDCRegistration{
		ClientID:        "zenmind-gateway",
		IDTokenTTL:      36 * time.Hour,
		RedirectURL:     "https://bot.zeroer.net/auth/oidc/callback",
		StatusTokenFile: filepath.Join(dir, "..", "..", "secrets", "gateway-session-status.key"),
	}
	if clients.Web != want {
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
