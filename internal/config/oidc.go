package config

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"go.yaml.in/yaml/v3"
)

const (
	defaultDesktopIDTokenTTL = 24 * time.Hour
	defaultWebIDTokenTTL     = 36 * time.Hour
)

type OIDCClients struct {
	DesktopPolicy     TokenPolicy
	DesktopClientID   string
	DesktopIDTokenTTL time.Duration
	Web               WebOIDCRegistration
}

type WebOIDCRegistration struct {
	Policy                TokenPolicy
	ClientID              string
	RedirectURL           string
	StatusTokenFile       string
	OfflineGrantTokenFile string
	IDTokenTTL            time.Duration
}

func LocalGatewayRegistration() (WebOIDCRegistration, error) {
	dir := strings.TrimSpace(os.Getenv("OIDC_CLIENT_CONFIG_DIR"))
	var local WebOIDCRegistration
	if dir == "" {
		if os.Getenv("LOCAL_GATEWAY_OIDC_ENABLED") != "true" {
			return local, nil
		}
		local.ClientID = os.Getenv("LOCAL_GATEWAY_CLIENT_ID")
		local.RedirectURL = os.Getenv("LOCAL_GATEWAY_REDIRECT_URI")
		local.StatusTokenFile = os.Getenv("LOCAL_GATEWAY_STATUS_TOKEN_FILE")
		if !filepath.IsAbs(local.StatusTokenFile) {
			return WebOIDCRegistration{}, errors.New("LOCAL_GATEWAY_STATUS_TOKEN_FILE requires an absolute path")
		}
	} else {
		var file struct {
			Policy      TokenPolicy    `yaml:",inline"`
			IDTokenTTL  *time.Duration `yaml:"id_token_ttl"`
			Enabled     bool           `yaml:"enabled"`
			ClientID    string         `yaml:"client_id"`
			RedirectURL string         `yaml:"redirect_uri"`
			TokenFile   string         `yaml:"session_status_token_file"`
		}
		err := readOIDCClientFile(filepath.Join(dir, "bot-gateway-local.yml"), &file)
		if errors.Is(err, os.ErrNotExist) || (err == nil && !file.Enabled) {
			return local, nil
		}
		if err != nil {
			return local, err
		}
		if err := file.Policy.validate(false, false); err != nil {
			return local, err
		}
		if file.IDTokenTTL != nil {
			if *file.IDTokenTTL < time.Second || *file.IDTokenTTL%time.Second != 0 {
				return local, errors.New("invalid id_token_ttl")
			}
			local.IDTokenTTL = *file.IDTokenTTL
		}
		local.Policy = file.Policy
		local.ClientID, local.RedirectURL, local.StatusTokenFile = file.ClientID, file.RedirectURL, file.TokenFile
		if local.StatusTokenFile != "" && !filepath.IsAbs(local.StatusTokenFile) {
			local.StatusTokenFile = filepath.Join(dir, local.StatusTokenFile)
		}
	}
	if local.ClientID == "" || local.RedirectURL == "" || local.StatusTokenFile == "" {
		return WebOIDCRegistration{}, errors.New("local gateway requires client_id, redirect_uri and session_status_token_file")
	}
	return local, nil
}

func OIDCClientsFromEnv() (OIDCClients, error) {
	if dir := strings.TrimSpace(os.Getenv("OIDC_CLIENT_CONFIG_DIR")); dir != "" {
		return loadOIDCClients(dir)
	}

	web := WebOIDCRegistration{
		ClientID:              os.Getenv("WEB_OIDC_CLIENT_ID"),
		RedirectURL:           os.Getenv("WEB_OIDC_REDIRECT_URI"),
		StatusTokenFile:       os.Getenv("OIDC_SESSION_STATUS_TOKEN_FILE"),
		OfflineGrantTokenFile: env("OIDC_OFFLINE_GRANT_TOKEN_FILE", os.Getenv("OIDC_MODEL_GRANT_TOKEN_FILE")),
		IDTokenTTL:            envDuration("WEB_OIDC_ID_TOKEN_TTL", defaultWebIDTokenTTL),
	}
	if web.ClientID == "" && web.RedirectURL == "" && web.StatusTokenFile == "" {
		// The legacy variables form a complete registration.
		web.ClientID = os.Getenv("SSO_GATEWAY_CLIENT_ID")
		web.RedirectURL = os.Getenv("SSO_GATEWAY_REDIRECT_URL")
		web.StatusTokenFile = os.Getenv("SSO_GATEWAY_STATUS_TOKEN_FILE")
	}

	return OIDCClients{
		DesktopClientID:   strings.TrimSpace(os.Getenv("DESKTOP_OIDC_CLIENT_ID")),
		DesktopIDTokenTTL: envDuration("DESKTOP_OIDC_ID_TOKEN_TTL", defaultDesktopIDTokenTTL),
		Web:               web,
	}, nil
}

type oidcClientFile struct {
	Policy     TokenPolicy   `yaml:",inline"`
	ClientID   string        `yaml:"client_id"`
	IDTokenTTL time.Duration `yaml:"id_token_ttl"`
}

type webOIDCClientFile struct {
	Client                oidcClientFile `yaml:",inline"`
	Enabled               bool           `yaml:"enabled"`
	RedirectURL           string         `yaml:"redirect_uri"`
	StatusTokenFile       string         `yaml:"session_status_token_file"`
	OfflineGrantTokenFile string         `yaml:"offline_grant_token_file"`
	LegacyGrantTokenFile  string         `yaml:"model_grant_token_file"`
}

func loadOIDCClients(dir string) (OIDCClients, error) {
	desktopPath := filepath.Join(dir, "desktop.yml")
	desktop := oidcClientFile{IDTokenTTL: defaultDesktopIDTokenTTL}
	if err := readOIDCClientFile(desktopPath, &desktop); err != nil {
		return OIDCClients{}, err
	}
	if err := desktop.validate(desktopPath); err != nil {
		return OIDCClients{}, err
	}
	if err := desktop.Policy.validate(true, false); err != nil {
		return OIDCClients{}, fmt.Errorf("%s: %w", desktopPath, err)
	}
	clients := OIDCClients{
		DesktopPolicy:     desktop.Policy,
		DesktopClientID:   desktop.ClientID,
		DesktopIDTokenTTL: desktop.IDTokenTTL,
		Web:               WebOIDCRegistration{IDTokenTTL: defaultWebIDTokenTTL},
	}

	webPath := filepath.Join(dir, "bot-gateway-web.yml")
	web := webOIDCClientFile{
		Client:  oidcClientFile{IDTokenTTL: defaultWebIDTokenTTL},
		Enabled: true,
	}
	if err := readOIDCClientFile(webPath, &web); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return clients, nil
		}
		return OIDCClients{}, err
	}
	if !web.Enabled {
		return clients, nil
	}
	if err := web.Client.validate(webPath); err != nil {
		return OIDCClients{}, err
	}
	resolve := func(path string) string {
		if path != "" && !filepath.IsAbs(path) {
			return filepath.Join(dir, path)
		}
		return path
	}
	if web.OfflineGrantTokenFile == "" {
		web.OfflineGrantTokenFile = web.LegacyGrantTokenFile
	} else if web.LegacyGrantTokenFile != "" && resolve(web.LegacyGrantTokenFile) != resolve(web.OfflineGrantTokenFile) {
		return OIDCClients{}, errors.New("conflicting offline grant credentials")
	}
	if err := web.Client.Policy.validate(false, web.OfflineGrantTokenFile != ""); err != nil {
		return OIDCClients{}, fmt.Errorf("%s: %w", webPath, err)
	}
	clients.Web = WebOIDCRegistration{
		Policy:                web.Client.Policy,
		ClientID:              web.Client.ClientID,
		RedirectURL:           web.RedirectURL,
		StatusTokenFile:       resolve(web.StatusTokenFile),
		OfflineGrantTokenFile: resolve(web.OfflineGrantTokenFile),
		IDTokenTTL:            web.Client.IDTokenTTL,
	}
	return clients, nil
}

func (client oidcClientFile) validate(path string) error {
	id := client.ClientID
	if id == "" || len(id) > 256 || strings.TrimSpace(id) != id || strings.IndexFunc(id, unicode.IsControl) >= 0 {
		return fmt.Errorf("%s: invalid client_id", path)
	}
	if client.IDTokenTTL < time.Second || client.IDTokenTTL%time.Second != 0 {
		return fmt.Errorf("%s: id_token_ttl must be a positive whole number of seconds", path)
	}
	return nil
}

func readOIDCClientFile(path string, dst any) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()

	decoder := yaml.NewDecoder(file)
	decoder.KnownFields(true)
	if err := decoder.Decode(dst); err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%s: expected a single YAML document", path)
	}
	return nil
}
