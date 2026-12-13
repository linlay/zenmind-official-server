package config

import (
	"strings"
	"testing"
)

func brandEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{"BRAND_NAME", "COOKIE_NAME", "SSO_HEADER_PREFIX", "SSO_JWT_AUDIENCES", "SSO_SERVICE_AUDIENCE", "MARKET_JWT_AUDIENCE", "SMTP_USERNAME", "SMTP_FROM", "MYSQL_USER", "MYSQL_DATABASE", "DATABASE_URL", "MARKET_SERVER_URL", "SQLITE_DB_PATH", "RELEASE_ROOT"} {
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
	if cfg.BrandName != "ZenMind" || cfg.CookieName != "zenmind_session" || cfg.SSOHeaderPrefix != "X-ZenMind" || cfg.ServiceAudience != "zenmind-services" || cfg.MarketServerURL != "http://zenmind-market-server:8088" || !strings.Contains(cfg.DatabaseURL, "/zenmind_website?") {
		t.Fatal("incompatible deployment defaults")
	}
	if cfg.SMTPUsername != "" || cfg.SMTPFrom != "" {
		t.Fatal("unexpected email fallback")
	}
	db, root, err := ReleasePaths()
	if err != nil || db != "/docker/zenmind-official-server/data/data.sqlite" || root != "/docker/zenmind-releases" {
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
