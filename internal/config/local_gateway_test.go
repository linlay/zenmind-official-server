package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLocalGatewaySwitch(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("OIDC_CLIENT_CONFIG_DIR", "")
	t.Setenv("LOCAL_GATEWAY_OIDC_ENABLED", "false")
	t.Setenv("LOCAL_GATEWAY_CLIENT_ID", "fixture-env")
	t.Setenv("LOCAL_GATEWAY_REDIRECT_URI", "http://127.0.0.1:39112/env")
	t.Setenv("LOCAL_GATEWAY_STATUS_TOKEN_FILE", filepath.Join(dir, "env.key"))
	check := func(want string, invalid bool) {
		t.Helper()
		registration, err := LocalGatewayRegistration()
		got := registration.StatusTokenFile
		if got != want || (err != nil) != invalid {
			t.Fatalf("got %q, %v", got, err)
		}
	}
	check("", false)
	t.Setenv("LOCAL_GATEWAY_OIDC_ENABLED", "true")
	check(filepath.Join(dir, "env.key"), false)
	t.Setenv("OIDC_CLIENT_CONFIG_DIR", dir)
	check("", false)
	write := func(content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "bot-gateway-local.yml"), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("enabled: true\nclient_id: fixture-yaml\nredirect_uri: http://127.0.0.1:39113/yaml\nsession_status_token_file: local.key\n")
	if registration, err := LocalGatewayRegistration(); err != nil || registration.ClientID != "fixture-yaml" || registration.RedirectURL != "http://127.0.0.1:39113/yaml" {
		t.Fatal("YAML registration did not override environment")
	}
	check(filepath.Join(dir, "local.key"), false)
	write("enabled: false\n")
	check("", false)
	write("enabled: true\n")
	check("", true)
	write("enabled: true\nredirect_uri: https://invalid.example/\n")
	check("", true)
}
