package config

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

type brandConfig struct {
	Name               string        `yaml:"name"`
	CookieName         string        `yaml:"cookie_name"`
	HeaderPrefix       string        `yaml:"header_prefix"`
	ServiceAudience    string        `yaml:"service_audience"`
	MySQLUser          string        `yaml:"mysql_user"`
	MySQLDatabase      string        `yaml:"mysql_database"`
	MarketServerURL    string        `yaml:"market_server_url"`
	LegacyHeaderPrefix string        `yaml:"legacy_header_prefix"`
	MarketAPIPath      string        `yaml:"market_api_path"`
	MarketAudience     string        `yaml:"market_audience"`
	MarketScope        string        `yaml:"market_scope"`
	TrustedProxyCIDRs  []string      `yaml:"trusted_proxy_cidrs"`
	AuthLoginURL       string        `yaml:"auth_login_url"`
	AuthSuccessURL     string        `yaml:"auth_success_url"`
	AuthFailureURL     string        `yaml:"auth_failure_url"`
	SMTPHost           string        `yaml:"smtp_host"`
	Login              LoginPolicy   `yaml:"login"`
	Access             AccessPolicy  `yaml:"access"`
	Release            ReleasePolicy `yaml:"release"`
}

func loadBrand() (brandConfig, error) {
	file := env("BRAND_CONFIG_FILE", "configs/brand.yaml")
	var d brandConfig
	if err := readYAML(file, &d); err != nil {
		return d, fmt.Errorf("load brand configuration %q: %w", file, err)
	}
	if err := d.Release.validate(); err != nil {
		return d, fmt.Errorf("%s: release: %w", file, err)
	}
	return d, nil
}

// LoadReleasePolicy does not require database or authentication credentials.
func LoadReleasePolicy() (ReleasePolicy, error) {
	d, err := loadBrand()
	if err != nil {
		return ReleasePolicy{}, err
	}
	p := d.Release
	p.DB = env(sqliteDBPathEnv, p.DB)
	p.Root = env("RELEASE_ROOT", p.Root)
	return p, nil
}

var headerPrefixPattern = regexp.MustCompile(`^[Xx]-[A-Za-z0-9]+(-[A-Za-z0-9]+)*$`)

func (cfg *Config) configureBrand(d brandConfig) error {
	cfg.BrandName = strings.TrimSpace(env("BRAND_NAME", d.Name))
	if cfg.BrandName == "" || strings.IndexFunc(cfg.BrandName, unicode.IsControl) >= 0 {
		return errors.New("BRAND_NAME must be a non-empty single line")
	}
	cfg.SSOHeaderPrefix = env("SSO_HEADER_PREFIX", d.HeaderPrefix)
	if !headerPrefixPattern.MatchString(cfg.SSOHeaderPrefix) {
		return errors.New("SSO_HEADER_PREFIX must be an X- prefixed HTTP header namespace")
	}
	cfg.LegacyHeaderPrefix = env("SSO_LEGACY_HEADER_PREFIX", d.LegacyHeaderPrefix)
	if cfg.LegacyHeaderPrefix != "" && !headerPrefixPattern.MatchString(cfg.LegacyHeaderPrefix) {
		return errors.New("invalid legacy header prefix")
	}
	if err := (&http.Cookie{Name: cfg.CookieName}).Valid(); err != nil {
		return errors.New("invalid session cookie name")
	}
	if !validServiceScope(cfg.MarketScope) || !validTokenValue(cfg.MarketJWTAudience) {
		return errors.New("expected a single market scope and audience")
	}
	if cfg.MarketServerURL != "" {
		if !validPath(cfg.MarketAPIPath) {
			return errors.New("market_api_path must be an absolute path")
		}
		u, err := url.Parse(cfg.MarketServerURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(cfg.MarketServerURL, "#") {
			return errors.New("invalid market server URL")
		}
	}
	login, err := url.Parse(cfg.AuthLoginURL)
	if err != nil || login.IsAbs() || login.Host != "" || strings.HasPrefix(cfg.AuthLoginURL, "//") ||
		strings.ContainsAny(cfg.AuthLoginURL, "\\#") || !validPath(login.EscapedPath()) {
		return errors.New("auth_login_url must be a local absolute path")
	}
	for _, cidr := range cfg.TrustedProxyCIDRs {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			return fmt.Errorf("invalid trusted proxy CIDR %q", cidr)
		}
	}
	if err := cfg.Login.validate(); err != nil {
		return err
	}
	if err := cfg.Access.validate(); err != nil {
		return err
	}
	for _, audience := range cfg.SSOJWTAudiences {
		if !validTokenValue(audience) {
			return errors.New("invalid service audience")
		}
	}
	// Select just one of the desktop audiences for UserInfo.
	cfg.ServiceAudience = strings.TrimSpace(env("SSO_SERVICE_AUDIENCE", ""))
	if cfg.ServiceAudience == "" {
		cfg.ServiceAudience = d.ServiceAudience
		if len(cfg.SSOJWTAudiences) == 1 {
			cfg.ServiceAudience = cfg.SSOJWTAudiences[0]
		}
	}
	if !slices.Contains(cfg.SSOJWTAudiences, cfg.ServiceAudience) || cfg.ServiceAudience == cfg.MarketJWTAudience {
		return errors.New("SSO_SERVICE_AUDIENCE must select one non-Market audience from SSO_JWT_AUDIENCES")
	}
	return nil
}
