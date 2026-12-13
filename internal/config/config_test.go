package config

import (
	"testing"
	"time"
)

func TestOIDCClientsFromEnvLoadsIDTokenLifetimes(t *testing.T) {
	t.Setenv("OIDC_CLIENT_CONFIG_DIR", "")
	t.Setenv("SSO_JWT_TTL", "12h")
	for _, tc := range []struct {
		name, desktopEnv, webEnv string
		desktop, web             time.Duration
	}{
		{name: "defaults", desktop: 24 * time.Hour, web: 36 * time.Hour},
		{name: "overrides", desktopEnv: "6h", webEnv: "8h", desktop: 6 * time.Hour, web: 8 * time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("DESKTOP_OIDC_ID_TOKEN_TTL", tc.desktopEnv)
			t.Setenv("WEB_OIDC_ID_TOKEN_TTL", tc.webEnv)
			cfg, err := OIDCClientsFromEnv()
			if err != nil {
				t.Fatal(err)
			}
			if cfg.DesktopIDTokenTTL != tc.desktop || cfg.Web.IDTokenTTL != tc.web {
				t.Fatalf("unexpected lifetimes: desktop ID %s, web ID %s", cfg.DesktopIDTokenTTL, cfg.Web.IDTokenTTL)
			}
		})
	}
}

func TestFromEnvLoadsAvatarProxyConfiguration(t *testing.T) {
	t.Setenv("DATABASE_URL", "database")
	t.Setenv("INIT_ADMIN_EMAIL", "admin@example.com")
	t.Setenv("INIT_ADMIN_PASSWORD", "password")
	t.Setenv("AUTH_PUBLIC_ORIGIN", "https://www.zenmind.cc/")
	t.Setenv("AVATAR_PROXY_ENABLED", "true")
	t.Setenv(
		"AVATAR_UPSTREAM_ORIGINS",
		"https://lh3.googleusercontent.com, https://images.example.com",
	)
	t.Setenv("AVATAR_CACHE_DIR", "/tmp/avatar-cache")
	t.Setenv("AVATAR_CACHE_TTL", "6h")
	t.Setenv("AVATAR_FETCH_TIMEOUT", "3s")
	t.Setenv("AVATAR_MAX_BYTES", "524288")

	cfg, err := FromEnv()
	if err != nil {
		t.Fatalf("FromEnv: %v", err)
	}
	if cfg.AuthPublicOrigin != "https://www.zenmind.cc" {
		t.Fatalf("AuthPublicOrigin = %q", cfg.AuthPublicOrigin)
	}
	if !cfg.AvatarProxyEnabled {
		t.Fatal("AvatarProxyEnabled = false")
	}
	if len(cfg.AvatarUpstreamOrigins) != 2 ||
		cfg.AvatarUpstreamOrigins[0] != "https://lh3.googleusercontent.com" ||
		cfg.AvatarUpstreamOrigins[1] != "https://images.example.com" {
		t.Fatalf("AvatarUpstreamOrigins = %#v", cfg.AvatarUpstreamOrigins)
	}
	if cfg.AvatarCacheDir != "/tmp/avatar-cache" ||
		cfg.AvatarCacheTTL != 6*time.Hour ||
		cfg.AvatarFetchTimeout != 3*time.Second ||
		cfg.AvatarMaxBytes != 524288 {
		t.Fatalf("avatar config = %#v", cfg)
	}
}

func TestFromEnvRejectsIncompleteAvatarProxyConfiguration(t *testing.T) {
	t.Setenv("DATABASE_URL", "database")
	t.Setenv("INIT_ADMIN_EMAIL", "admin@example.com")
	t.Setenv("INIT_ADMIN_PASSWORD", "password")
	t.Setenv("AVATAR_PROXY_ENABLED", "true")
	t.Setenv("AUTH_PUBLIC_ORIGIN", "https://www.zenmind.cc")
	t.Setenv("AVATAR_UPSTREAM_ORIGINS", "http://lh3.googleusercontent.com")

	if _, err := FromEnv(); err == nil {
		t.Fatal("FromEnv accepted an insecure avatar upstream origin")
	}
}

func TestOfflineAccessTTL(t *testing.T) {
	brandEnv(t)
	for v, want := range map[string]time.Duration{"": 30 * time.Minute, "45m": 45 * time.Minute, "0s": 0, "-5m": 0, "1.5s": 0, "invalid": 0} {
		t.Setenv("BOT_MODEL_TOKEN_TTL", "")
		t.Setenv("OFFLINE_ACCESS_TOKEN_TTL", v)
		cfg, err := FromEnv()
		if (err != nil) != (want == 0) || cfg.OfflineAccessTTL != want {
			t.Errorf("%q: got %v, err=%v", v, cfg.OfflineAccessTTL, err)
		}
	}
}
