package auth

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/linlay/zenmind-official-server/internal/config"
)

type OIDCClient struct {
	config.OIDCRegistration
	StatusToken       string
	OfflineGrantToken string
}

func LoadOIDCClients(registrations []config.OIDCRegistration) (map[string]*OIDCClient, error) {
	clients := make(map[string]*OIDCClient, len(registrations))
	redirects := make(map[string]bool)
	credentials := make(map[string]bool)
	for _, reg := range registrations {
		c := &OIDCClient{OIDCRegistration: reg}
		var err error
		switch {
		case clients[c.ClientID] != nil:
			err = errors.New("duplicate client ID")
		case c.ClientType == "web":
			err = c.loadWebCredentials()
			if err == nil && redirects[c.RedirectURL] {
				err = errors.New("duplicate redirect URI")
			}
			if err == nil && (credentials[c.StatusToken] || credentials[c.OfflineGrantToken]) {
				err = errors.New("credentials cannot be shared across clients")
			}
		case c.ClientType != "native":
			err = errors.New("unrecognized client type")
		}
		if err != nil {
			if reg.Optional {
				log.Printf("optional OIDC client %q disabled: %v", reg.ClientID, err)
				continue
			}
			return nil, fmt.Errorf("OIDC client %q: %w", reg.ClientID, err)
		}
		if c.ClientType == "web" {
			redirects[c.RedirectURL] = true
			credentials[c.StatusToken] = true
			if c.OfflineGrantToken != "" {
				credentials[c.OfflineGrantToken] = true
			}
		}
		clients[c.ClientID] = c
	}
	if len(clients) == 0 {
		return nil, errors.New("no usable OIDC clients")
	}
	return clients, nil
}

func (c *OIDCClient) loadWebCredentials() error {
	u, err := url.Parse(c.RedirectURL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(c.RedirectURL, "#") || u.Path == "" {
		return errors.New("expected an exact callback URL without userinfo, query or fragment")
	}
	loopback := net.ParseIP(u.Hostname()).IsLoopback()
	if c.LoopbackOnly && !loopback {
		return errors.New("loopback_only requires a loopback IP")
	}
	if u.Scheme != "https" && !(loopback && u.Scheme == "http") {
		return errors.New("non-loopback callbacks require HTTPS")
	}
	if loopback && !c.RequireLoginCredential {
		return errors.New("set require_login_credential: true for loopback callbacks")
	}
	if loopback || u.Port() != "" || strings.HasSuffix(u.Host, ":") {
		port, err := strconv.ParseUint(u.Port(), 10, 16)
		if err != nil || port == 0 {
			return errors.New("invalid callback port; loopback IPs require an explicit port")
		}
	}
	c.StatusToken, err = readOIDCServiceToken(c.StatusTokenFile)
	if err != nil {
		return fmt.Errorf("session status credential: %w", err)
	}
	if c.OfflineGrantTokenFile != "" {
		c.OfflineGrantToken, err = readOIDCServiceToken(c.OfflineGrantTokenFile)
		if err != nil {
			return fmt.Errorf("offline grant credential: %w", err)
		}
		if c.OfflineGrantToken == c.StatusToken {
			return errors.New("offline grant and session status credentials must be distinct")
		}
	}
	return nil
}

func (c *OIDCClient) acceptsCredential(token string) bool {
	return token != "" && subtle.ConstantTimeCompare([]byte(token), []byte(c.StatusToken)) == 1
}

func readOIDCServiceToken(tokenFile string) (string, error) {
	raw, err := os.ReadFile(tokenFile)
	if err != nil {
		return "", err
	}
	for len(raw) > 0 && (raw[len(raw)-1] == '\n' || raw[len(raw)-1] == '\r') {
		raw = raw[:len(raw)-1]
	}
	if len(raw) < 32 || len(raw) > 4096 {
		return "", errors.New("service credential must contain 32 to 4096 visible ASCII characters")
	}
	for _, b := range raw {
		if b < 33 || b > 126 {
			return "", errors.New("service credential must contain 32 to 4096 visible ASCII characters")
		}
	}
	return string(raw), nil
}
