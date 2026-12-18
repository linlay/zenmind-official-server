package config

import (
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"go.yaml.in/yaml/v3"
)

// OIDCRegistration describes one client. Neither its ID nor its filename
// selects a protocol, credential or grant policy.
type OIDCRegistration struct {
	ClientType             string         `yaml:"client_type"`
	ClientID               string         `yaml:"client_id"`
	Enabled                bool           `yaml:"enabled"`
	Optional               bool           `yaml:"optional"`
	Policy                 TokenPolicy    `yaml:",inline"`
	IDTokenTTL             *time.Duration `yaml:"id_token_ttl"`
	RedirectURL            string         `yaml:"redirect_uri"`
	LoopbackOnly           bool           `yaml:"loopback_only"`
	RequireLoginCredential bool           `yaml:"require_login_credential"`
	StatusTokenFile        string         `yaml:"session_status_token_file"`
	OfflineGrantTokenFile  string         `yaml:"offline_grant_token_file"`
}

func LoadOIDCRegistrations() ([]OIDCRegistration, error) {
	dir := strings.TrimSpace(os.Getenv("OIDC_CLIENT_CONFIG_DIR"))
	if dir == "" {
		return nil, errors.New("OIDC_CLIENT_CONFIG_DIR is required; migrate OIDC client registrations to YAML")
	}
	return loadOIDCClients(dir)
}

func loadOIDCClients(dir string) ([]OIDCRegistration, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var required, optional []OIDCRegistration
	hasNative := false
	for _, entry := range entries {
		name := entry.Name()
		ext := filepath.Ext(name)
		if strings.HasPrefix(name, ".") || entry.IsDir() || (ext != ".yml" && ext != ".yaml") {
			continue
		}
		var reg OIDCRegistration
		path := filepath.Join(dir, name)
		err := readOIDCClientFile(path, &reg)
		if err == nil && !reg.Enabled {
			continue
		}
		if err == nil {
			err = reg.validate()
		}
		if err != nil {
			if reg.Optional {
				log.Printf("optional OIDC registration %q disabled: invalid configuration", name)
				continue
			}
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		for _, file := range []*string{&reg.StatusTokenFile, &reg.OfflineGrantTokenFile} {
			if *file != "" && !filepath.IsAbs(*file) {
				*file = filepath.Join(dir, *file)
			}
		}
		if reg.Optional {
			optional = append(optional, reg)
		} else {
			required = append(required, reg)
		}
		hasNative = hasNative || reg.ClientType == "native"
	}
	// Losing the native registration would reactivate the old desktop ticket routes.
	if !hasNative {
		return nil, errors.New("expected an enabled native OIDC registration")
	}
	// An optional registration must never shadow a required one.
	return append(required, optional...), nil
}

func (c OIDCRegistration) validate() error {
	id := c.ClientID
	if id == "" || len(id) > 256 || strings.TrimSpace(id) != id || strings.IndexFunc(id, unicode.IsControl) >= 0 {
		return errors.New("invalid client_id")
	}
	if ttl := c.IDTokenTTL; ttl != nil && (*ttl < time.Second || *ttl%time.Second != 0) {
		return errors.New("id_token_ttl must be a positive whole number of seconds")
	}
	switch c.ClientType {
	case "native":
		if c.Optional || c.RedirectURL != "" || c.StatusTokenFile != "" || c.OfflineGrantTokenFile != "" || c.LoopbackOnly || c.RequireLoginCredential {
			return errors.New("native clients cannot use Web registration options")
		}
	case "web":
		if c.RedirectURL == "" || c.StatusTokenFile == "" {
			return errors.New("web clients require redirect_uri and session_status_token_file")
		}
	default:
		return errors.New("client_type must be native or web")
	}
	return c.Policy.validate(c.ClientType == "native", c.OfflineGrantTokenFile != "")
}

func readOIDCClientFile(path string, dst *OIDCRegistration) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()

	decoder := yaml.NewDecoder(file)
	decoder.KnownFields(true)
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("expected a single YAML document")
	}
	return nil
}
