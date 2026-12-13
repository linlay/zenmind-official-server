package config

import (
	_ "embed"
	"errors"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"go.yaml.in/yaml/v3"
)

//go:embed brand.yaml
var brandDefaults []byte

type brandConfig struct {
	Name            string `yaml:"name"`
	CookieName      string `yaml:"cookie_name"`
	HeaderPrefix    string `yaml:"header_prefix"`
	ServiceAudience string `yaml:"service_audience"`
	MySQLUser       string `yaml:"mysql_user"`
	MySQLDatabase   string `yaml:"mysql_database"`
	MarketServerURL string `yaml:"market_server_url"`
	ReleaseDB       string `yaml:"release_db"`
	ReleaseRoot     string `yaml:"release_root"`
}

func loadDefaults() (brandConfig, error) {
	var defaults brandConfig
	err := yaml.Unmarshal(brandDefaults, &defaults)
	return defaults, err
}

func ReleasePaths() (db, root string, err error) {
	d, err := loadDefaults()
	if err != nil {
		return "", "", err
	}
	return env(sqliteDBPathEnv, d.ReleaseDB), env("RELEASE_ROOT", d.ReleaseRoot), nil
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
	cfg.LegacyHeaderPrefix = d.HeaderPrefix
	// A multi-audience desktop token must not broaden UserInfo or offline grants.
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
