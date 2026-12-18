package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func brandEnv(t *testing.T) {
	t.Helper()
	t.Setenv("BRAND_CONFIG_FILE", "../../configs/brand.yaml")
	for _, key := range []string{
		"AUTH_LOGIN_URL", "SMTP_HOST", "TRUSTED_PROXY_CIDRS", "BRAND_NAME", "COOKIE_NAME",
		"SSO_HEADER_PREFIX", "SSO_LEGACY_HEADER_PREFIX", "SSO_JWT_AUDIENCES", "SSO_SERVICE_AUDIENCE",
		"MARKET_JWT_AUDIENCE", "MARKET_JWT_SCOPE", "MARKET_SERVER_URL", "MARKET_API_PATH",
		"SMTP_USERNAME", "SMTP_FROM", "MYSQL_USER", "MYSQL_DATABASE", "DATABASE_URL", "SQLITE_DB_PATH", "RELEASE_ROOT",
	} {
		t.Setenv(key, "")
	}
	t.Setenv("MYSQL_PASSWORD", "test")
	t.Setenv("INIT_ADMIN_EMAIL", "admin@example.test")
	t.Setenv("INIT_ADMIN_PASSWORD", "test")
	t.Setenv("AVATAR_PROXY_ENABLED", "false")
}

func TestBrandDeploymentDefaults(t *testing.T) {
	brandEnv(t)
	cfg, err := FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BrandName != "ZenMind" || cfg.CookieName != "zenmind_session" || cfg.SSOHeaderPrefix != "X-ZenMind" || cfg.ServiceAudience != "zenmind-services" || cfg.MarketAPIPath != "/api" || cfg.MarketServerURL != "http://zenmind-market-server:8088" || !strings.Contains(cfg.DatabaseURL, "/zenmind_website?") {
		t.Fatal("incompatible deployment defaults")
	}
	if cfg.SMTPUsername != "" || cfg.SMTPFrom != "" {
		t.Fatal("unexpected email fallback")
	}
	release, err := LoadReleasePolicy()
	if err != nil || release.DB != "/docker/zenmind-official-server/data/data.sqlite" || release.Root != "/docker/zenmind-releases" {
		t.Fatal("release defaults changed")
	}
	t.Setenv("BRAND_NAME", "示例 Site")
	renamed, err := FromEnv()
	if err != nil || renamed.BrandName != "示例 Site" || renamed.CookieName != cfg.CookieName || renamed.SSOHeaderPrefix != cfg.SSOHeaderPrefix || renamed.ServiceAudience != cfg.ServiceAudience {
		t.Fatal("display name affected protocol settings", err)
	}
}

func TestBrandOverrides(t *testing.T) {
	brandEnv(t)
	t.Setenv("COOKIE_NAME", "example_session")
	t.Setenv("SSO_HEADER_PREFIX", "X-Example")
	t.Setenv("SSO_JWT_AUDIENCES", "example-services")
	cfg, err := FromEnv()
	if err != nil || cfg.CookieName != "example_session" || cfg.SSOHeaderPrefix != "X-Example" || cfg.LegacyHeaderPrefix != "X-ZenMind" || cfg.ServiceAudience != "example-services" {
		t.Fatal("custom deployment settings ignored", err)
	}
	t.Setenv("SSO_JWT_AUDIENCES", "another,example-services")
	if _, err := FromEnv(); err == nil {
		t.Fatal("ambiguous service audience")
	}
	t.Setenv("SSO_SERVICE_AUDIENCE", "example-services")
	cfg, err = FromEnv()
	if err != nil || cfg.ServiceAudience != "example-services" {
		t.Fatal("explicit audience ignored", err)
	}
	for key, value := range map[string]string{"SSO_SERVICE_AUDIENCE": "unrelated", "SSO_HEADER_PREFIX": "X-Unsafe: test", "BRAND_NAME": "Site\r\nBcc: invalid"} {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, value)
			if _, err := FromEnv(); err == nil {
				t.Fatal("accepted invalid value")
			}
		})
	}
}

func TestExternalBrandFile(t *testing.T) {
	brandEnv(t)
	file := filepath.Join(t.TempDir(), "other.yaml")
	t.Setenv("BRAND_CONFIG_FILE", file)
	if _, err := FromEnv(); err == nil {
		t.Fatal("missing brand file accepted")
	}
	original, err := os.ReadFile("../../configs/brand.yaml")
	if err != nil {
		t.Fatal(err)
	}
	data := strings.NewReplacer(
		"name: ZenMind", "name: Sample Site",
		"header_prefix: X-ZenMind", "header_prefix: X-Sample",
		"market_scope: market", "market_scope: catalog:read",
		"172.20.0.0/16", "192.0.2.0/24",
		"auth_login_url: /login", "auth_login_url: /signin?lang=en",
		"email_code_ttl: 10m", "email_code_ttl: 7m",
		"smtp.gmail.com", "smtp.example.test",
		"/docker/zenmind-releases", "/srv/release",
	).Replace(string(original))
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(data)
	t.Setenv("SSO_LEGACY_HEADER_PREFIX", "X-Previous")
	cfg, err := FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BrandName != "Sample Site" || cfg.SSOHeaderPrefix != "X-Sample" || cfg.LegacyHeaderPrefix != "X-Previous" ||
		cfg.MarketScope != "catalog:read" || cfg.SMTPHost != "smtp.example.test" || cfg.AuthLoginURL != "/signin?lang=en" || cfg.Login.EmailCodeTTL != 7*time.Minute ||
		strings.Join(cfg.TrustedProxyCIDRs, ",") != "192.0.2.0/24" {
		t.Fatal("deployment settings were not loaded")
	}
	policy, err := LoadReleasePolicy()
	if err != nil || policy.Root != "/srv/release" {
		t.Fatal("release settings not loaded", err)
	}
	t.Setenv("BRAND_NAME", "Custom")
	if cfg, err = FromEnv(); err != nil || cfg.BrandName != "Custom" {
		t.Fatal("environment precedence", err)
	}
	for _, bad := range []string{
		data + "\nunknown: bad\n", data + "\n---\nname: Another\n",
		strings.Replace(data, "/signin?lang=en", "//example.test/signin", 1),
		strings.Replace(data, "email_code_ttl: 7m", "email_code_ttl: 0s", 1),
		strings.Replace(data, "requests: 5,", "requests: 0,", 1),
		strings.Replace(data, "window: 15m", "window: -1s", 1),
		strings.Replace(data, "market_api_path: /api", "market_api_path: //outside", 1),
		strings.Replace(data, "directory: desktop", "directory: ..", 1),
		strings.Replace(data, "installer_keys: [windows, mac]", "installer_keys: [new, new]", 1),
		strings.Replace(data, "darwin-arm64: .zip", "darwin-arm64: ''", 1),
		strings.Replace(data, "/install/releases/desktop", "//other/dir", 1),
		strings.Replace(data, "session_service_scopes: [market", "session_service_scopes: [unknown", 1),
		strings.Replace(data, "X-Sample", "bad prefix", 1),
	} {
		write(bad)
		if _, err := FromEnv(); err == nil {
			t.Fatal("invalid deployment configuration accepted")
		}
	}
}
