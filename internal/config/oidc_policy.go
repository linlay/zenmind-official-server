package config

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

const TokenExchangeGrant = "urn:ietf:params:oauth:grant-type:token-exchange"

// Policy applies to one registered client. Omitted values inherit the existing
// environment defaults. Explicit zero or fractional second lifetimes are invalid.
type TokenPolicy struct {
	AllowedScopes []string        `yaml:"allowed_scopes"`
	ServiceScopes []string        `yaml:"service_scopes"`
	GrantTypes    []string        `yaml:"grant_types"`
	CodeTTL       *time.Duration  `yaml:"authorization_code_ttl"`
	AccessTTL     *time.Duration  `yaml:"access_token_ttl"`
	RefreshTTL    *time.Duration  `yaml:"refresh_token_ttl"`
	Exchange      *ExchangePolicy `yaml:"token_exchange"`
}

type ExchangePolicy struct {
	RefreshTTL *time.Duration `yaml:"refresh_token_ttl"`
	Scope      string         `yaml:"scope"`
	Audience   string         `yaml:"audience"`
	AccessTTL  *time.Duration `yaml:"access_token_ttl"`
}

func (p TokenPolicy) Allows(grant string) bool {
	if p.GrantTypes == nil {
		return grant == "authorization_code" || grant == "refresh_token" || grant == TokenExchangeGrant
	}
	return slices.Contains(p.GrantTypes, grant)
}

func (p TokenPolicy) validate(native, offline bool) error {
	if p.AllowedScopes != nil && !slices.Contains(p.AllowedScopes, "openid") {
		return errors.New("allowed_scopes must include openid")
	}
	for i, scope := range p.AllowedScopes {
		if (scope != "openid" && !(native && (scope == "email" || scope == "profile"))) || slices.Contains(p.AllowedScopes[:i], scope) {
			return fmt.Errorf("invalid or duplicate OIDC scope %q", scope)
		}
	}
	if !native && p.ServiceScopes != nil {
		return errors.New("service_scopes require a native registration")
	}
	for i, scope := range p.ServiceScopes {
		if !slices.Contains([]string{"market", "tunnel", "kanban", "im"}, scope) || slices.Contains(p.ServiceScopes[:i], scope) {
			return fmt.Errorf("invalid or duplicate service scope %q", scope)
		}
	}

	if p.GrantTypes != nil && len(p.GrantTypes) == 0 {
		return errors.New("grant_types must not be empty")
	}
	for i, g := range p.GrantTypes {
		if (g != "authorization_code" && g != "refresh_token" && g != TokenExchangeGrant) || slices.Contains(p.GrantTypes[:i], g) {
			return fmt.Errorf("invalid or duplicate grant type %q", g)
		}
	}
	if (p.Exchange != nil || slices.Contains(p.GrantTypes, TokenExchangeGrant)) && !offline {
		return errors.New("token exchange requires an offline grant credential")
	}
	if p.Exchange != nil && !p.Allows(TokenExchangeGrant) {
		return errors.New("token_exchange is disabled by grant_types")
	}
	if p.Exchange != nil || slices.Contains(p.GrantTypes, TokenExchangeGrant) {
		if !p.Allows("refresh_token") {
			return errors.New("offline exchange requires refresh_token")
		}
	}
	ttls := map[string]*time.Duration{"authorization_code_ttl": p.CodeTTL, "access_token_ttl": p.AccessTTL, "refresh_token_ttl": p.RefreshTTL}
	if e := p.Exchange; e != nil {
		if e.Scope == "" || strings.ContainsAny(e.Scope, " \t\r\n") || strings.ContainsAny(e.Audience, " ,\t\r\n") {
			return errors.New("token_exchange requires one scope and at most one audience")
		}
		ttls["token_exchange.access_token_ttl"] = e.AccessTTL
		ttls["token_exchange.refresh_token_ttl"] = e.RefreshTTL
	}
	for name, d := range ttls {
		if d != nil && (*d < time.Second || *d%time.Second != 0) {
			return fmt.Errorf("%s must be a positive whole number of seconds", name)
		}
	}
	return nil
}
