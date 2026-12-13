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
	t.Setenv("LOCAL_GATEWAY_STATUS_TOKEN_FILE", filepath.Join(dir, "env.key"))
	check := func(want string, invalid bool) {
		t.Helper()
		got, err := LocalGatewayTokenFile()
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
	write("enabled: true\nsession_status_token_file: local.key\n")
	check(filepath.Join(dir, "local.key"), false)
	write("enabled: false\n")
	check("", false)
	write("enabled: true\n")
	check("", true)
	write("enabled: true\nredirect_uri: https://invalid.example/\n")
	check("", true)
}
