package config

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// AccessPolicy separates the set of supported services from the grants made
// by each flow. Adding a supported service must not grant it to anyone.
type AccessPolicy struct {
	NativeCallbackPath   string   `yaml:"native_callback_path"`
	AllowedServiceScopes []string `yaml:"allowed_service_scopes"`
	NativeServiceScopes  []string `yaml:"native_service_scopes"`
	SessionServiceScopes []string `yaml:"session_service_scopes"`
}

func validTokenValue(s string) bool {
	return s != "" && strings.IndexFunc(s, func(r rune) bool {
		return r == ',' || unicode.IsSpace(r) || unicode.IsControl(r)
	}) < 0
}

func validServiceScope(s string) bool {
	switch s {
	case "openid", "email", "profile", "offline_access":
		return false
	}
	return validTokenValue(s)
}

func validateServiceScopes(scopes, allowed []string) error {
	for i, scope := range scopes {
		if !validServiceScope(scope) || !slices.Contains(allowed, scope) || slices.Contains(scopes[:i], scope) {
			return fmt.Errorf("invalid or duplicate service scope %q", scope)
		}
	}
	return nil
}

func (p AccessPolicy) validate() error {
	if p.NativeCallbackPath != "" && !validPath(p.NativeCallbackPath) {
		return errors.New("invalid native_callback_path")
	}
	if err := validateServiceScopes(p.AllowedServiceScopes, p.AllowedServiceScopes); err != nil {
		return err
	}
	if err := validateServiceScopes(p.NativeServiceScopes, p.AllowedServiceScopes); err != nil {
		return err
	}
	return validateServiceScopes(p.SessionServiceScopes, p.AllowedServiceScopes)
}

func validPath(s string) bool {
	return strings.HasPrefix(s, "/") && path.Clean(s) == s && !strings.Contains(s, "\\") && (&url.URL{Path: s}).EscapedPath() == s
}

type ReleasePolicy struct {
	DB                 string            `yaml:"db"`
	Root               string            `yaml:"root"`
	Directory          string            `yaml:"directory"`
	PublicBase         string            `yaml:"public_base"`
	InstallerKeys      []string          `yaml:"installer_keys"`
	ArtifactExtensions map[string]string `yaml:"artifact_extensions"`
}

var platformKey = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
var extension = regexp.MustCompile(`^\.[a-z0-9]+(\.[a-z0-9]+)*$`)

func (p ReleasePolicy) Allows(key string) bool {
	return slices.Contains(p.InstallerKeys, key)
}

func (p ReleasePolicy) validate() error {
	if !platformKey.MatchString(p.Directory) || !validPath(p.PublicBase) || p.PublicBase == "/" {
		return errors.New("invalid directory or public_base")
	}
	if len(p.InstallerKeys) == 0 || len(p.ArtifactExtensions) == 0 {
		return errors.New("installer_keys and artifact_extensions are required")
	}
	for i, k := range p.InstallerKeys {
		if !platformKey.MatchString(k) || slices.Contains(p.InstallerKeys[:i], k) {
			return fmt.Errorf("invalid or duplicate installer key %q", k)
		}
	}
	for k, ext := range p.ArtifactExtensions {
		if !platformKey.MatchString(k) || !extension.MatchString(ext) {
			return fmt.Errorf("invalid artifact extension for %q", k)
		}
	}
	return nil
}
