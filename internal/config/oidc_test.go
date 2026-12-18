package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

var testAccess = AccessPolicy{NativeCallbackPath: "/test/redirect"}

const nativeFixture = "enabled: true\nclient_type: native\nclient_id: native\n"
const webFixture = `enabled: true
client_type: web
client_id: client-a
redirect_uri: https://web.example.test/oidc
session_status_token_file: status.key
`

func writeOIDCFixture(t *testing.T, dir, name, contents string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestOIDCRegistrationsOnlyFromFiles(t *testing.T) {
	t.Setenv("OIDC_CLIENT_CONFIG_DIR", "")
	t.Setenv("DESKTOP_OIDC_CLIENT_ID", "obsolete")
	t.Setenv("WEB_OIDC_CLIENT_ID", "obsolete")
	t.Setenv("LOCAL_GATEWAY_OIDC_ENABLED", "true")
	t.Setenv("LOCAL_GATEWAY_CLIENT_ID", "obsolete")
	t.Setenv("LOCAL_GATEWAY_STATUS_TOKEN_FILE", "/obsolete")
	t.Setenv("LOCAL_GATEWAY_REDIRECT_URI", "http://127.0.0.1:31001/cb")
	if _, err := testAccess.LoadOIDCRegistrations(); err == nil || !strings.Contains(err.Error(), "OIDC_CLIENT_CONFIG_DIR") {
		t.Fatal("environment registration still active", err)
	}
	dir := t.TempDir()
	t.Setenv("OIDC_CLIENT_CONFIG_DIR", dir)
	writeOIDCFixture(t, dir, "native-dev.yaml", nativeFixture)
	clients, err := testAccess.LoadOIDCRegistrations()
	if err != nil || len(clients) != 1 || clients[0].ClientID != "native" {
		t.Fatal(clients, err)
	}
	// Even historical names are interchangeable and cannot confer privileges.
	writeOIDCFixture(t, dir, "web.yaml", webFixture)
	before, err := testAccess.loadOIDCClients(dir)
	if err != nil || len(before) != 2 {
		t.Fatal(before, err)
	}
	nativeName, webName := "native-dev.yaml", "web.yaml"
	for _, names := range [][2]string{{"bot-gateway-local.yml", "desktop.yml"}, {"bot-gateway-web.yml", "renamed.yml"}} {
		if err := os.Rename(filepath.Join(dir, nativeName), filepath.Join(dir, names[0])); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(filepath.Join(dir, webName), filepath.Join(dir, names[1])); err != nil {
			t.Fatal(err)
		}
		nativeName, webName = names[0], names[1]
		after, err := testAccess.loadOIDCClients(dir)
		if err != nil || !reflect.DeepEqual(before, after) {
			t.Fatal("filename changed registration", err)
		}
	}
}

func TestOIDCRegistrationsRejectInvalidYAML(t *testing.T) {
	for _, tc := range []struct{ name, contents, want string }{
		{"missing", "", "enabled OIDC"},
		{"unknown field", nativeFixture + "id_token_tll: 24h\n", "id_token_tll"},
		{"invalid duration", nativeFixture + "id_token_ttl: invalid\n", "time.Duration"},
		{"fractional seconds", nativeFixture + "id_token_ttl: 1500ms\n", "id_token_ttl"},
		{"zero seconds", nativeFixture + "id_token_ttl: 0s\n", "id_token_ttl"},
		{"missing ID", "enabled: true\nclient_type: native\n", "client_id"},
		{"missing type", "enabled: true\nclient_id: client\n", "client_type"},
		{"custom type", "enabled: true\nclient_id: x\nclient_type: gateway\n", "client_type"},
		{"native credential", nativeFixture + "session_status_token_file: illegal\n", "native"},
		{"missing web callback", "enabled: true\nclient_type: web\nclient_id: x\n", "redirect_uri"},
		{"multiple documents", nativeFixture + "---\nclient_id: other\n", "single YAML document"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.contents != "" {
				writeOIDCFixture(t, dir, "registration.yaml", tc.contents)
			}
			if _, err := testAccess.loadOIDCClients(dir); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected configuration error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestOfflineClientPolicy(t *testing.T) {
	dir := t.TempDir()
	writeOIDCFixture(t, dir, "a.yml", nativeFixture)
	write := func(extra string) ([]OIDCRegistration, error) {
		writeOIDCFixture(t, dir, "b.yaml", webFixture+extra)
		return testAccess.loadOIDCClients(dir)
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
	if err != nil || len(clients) != 2 {
		t.Fatal(clients, err)
	}
	c := clients[1]
	p := c.Policy
	if p.Exchange == nil || *p.Exchange.AccessTTL != 17*time.Minute || *p.Exchange.RefreshTTL != 720*time.Hour || *p.RefreshTTL != 72*time.Hour ||
		!p.Allows(TokenExchangeGrant) || c.OfflineGrantTokenFile != filepath.Join(dir, "offline.key") || c.StatusTokenFile != filepath.Join(dir, "status.key") {
		t.Fatal("policy not loaded")
	}
	for _, bad := range []string{
		"allowed_scopes: [openid, profile]\n", "service_scopes: [market]\n", "access_token_ttl: 0s\n", "grant_types: []\n", "grant_types: [password]\n",
		"offline_grant_token_file: offline.key\n", "model_grant_token_file: old.key\n",
		strings.Replace(example, "720h", "-1s", 1),
		strings.Replace(example, "offline_grant_token_file: offline.key", "", 1),
		strings.Replace(example, ", urn:ietf:params:oauth:grant-type:token-exchange", "", 1),
		strings.Replace(example, "refresh_token, ", "", 1),
		strings.Replace(example, "service-a", "service-a,other", 1),
		strings.Replace(example, "service-a", "", 1),
		strings.Replace(example, "tasks:execute", "", 1),
		strings.Split(example, "token_exchange:")[0],
	} {
		if _, err = write(bad); err == nil {
			t.Fatalf("invalid policy accepted: %s", bad)
		}
	}
}

func TestOptionalOIDCRegistration(t *testing.T) {
	dir := t.TempDir()
	writeOIDCFixture(t, dir, "last.yaml", nativeFixture)
	writeOIDCFixture(t, dir, "beta.yml", webFixture)
	for _, extra := range []string{"enabled: false\n", "enabled: true\noptional: true\nclient_type: web\n", "optional: true\n" + webFixture + "grant_types: [invalid]\n"} {
		writeOIDCFixture(t, dir, "a.yml", extra)
		clients, err := testAccess.loadOIDCClients(dir)
		if err != nil || len(clients) != 2 {
			t.Fatal(clients, err)
		}
	}
	writeOIDCFixture(t, dir, "a.yml", "optional: true\n"+webFixture)
	clients, err := testAccess.loadOIDCClients(dir)
	if err != nil || len(clients) != 3 || !clients[2].Optional {
		t.Fatal("optional registration takes priority", clients, err)
	}
}

func TestRegistrationServicePolicyAndWebOnly(t *testing.T) {
	p := AccessPolicy{NativeCallbackPath: "/default", AllowedServiceScopes: []string{"reports:read", "audit"}, NativeServiceScopes: []string{"reports:read"}}
	dir := t.TempDir()
	write := func(text string) ([]OIDCRegistration, error) {
		writeOIDCFixture(t, dir, "client.yml", text)
		return p.loadOIDCClients(dir)
	}
	for _, tc := range []struct {
		body, path string
		scopes     []string
	}{
		{webFixture, "", nil},
		{nativeFixture, "/default", []string{"reports:read"}},
		{nativeFixture + "service_scopes: []\n", "/default", []string{}},
		{nativeFixture + "callback_path: /app/auth\nservice_scopes: [audit]\n", "/app/auth", []string{"audit"}},
	} {
		regs, err := write(tc.body)
		if err != nil || len(regs) != 1 || regs[0].CallbackPath != tc.path || !reflect.DeepEqual(regs[0].Policy.ServiceScopes, tc.scopes) {
			t.Errorf("wrong policy for %s: %+v %v", tc.body, regs, err)
		}
	}
	for _, bad := range []string{
		webFixture + "callback_path: /native\n", nativeFixture + "callback_path: //other/path\n",
		nativeFixture + "callback_path: /a/../b\n", nativeFixture + "callback_path: /login?x=1\n",
		nativeFixture + "service_scopes: [unknown]\n", nativeFixture + "service_scopes: [audit, audit]\n",
	} {
		if _, err := write(bad); err == nil {
			t.Fatal("invalid client accepted", bad)
		}
	}
	for _, scope := range []string{"profile", "openid", "email", "other scope", "one,two", ""} {
		if err := (AccessPolicy{AllowedServiceScopes: []string{scope}}).validate(); err == nil {
			t.Fatal("invalid service scope accepted", scope)
		}
	}
}
