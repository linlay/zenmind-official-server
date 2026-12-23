package auth

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var errDesktopJWTNotConfigured = errors.New("desktop SSO JWT signer is not configured")

type DesktopJWTConfig struct {
	SessionServiceScopes []string
	ServiceAudience      string
	PrivateKeyFile       string
	PrivateKeyPEM        string
	Issuer               string
	Audiences            []string
	UsePublicSubject     bool
	KeyID                string
	TTL                  time.Duration
}

type identityJWTSigner struct {
	sessionScope     string
	serviceAudience  string
	privateKey       *rsa.PrivateKey
	issuer           string
	audiences        []string
	usePublicSubject bool
	keyID            string
	ttl              time.Duration
	err              error
}

type identityJWTResult struct {
	Token     string
	Issuer    string
	Audiences []string
	Scope     string
	ExpiresAt time.Time
}

type marketJWTProfile struct {
	Email   string `json:"email,omitempty"`
	Name    string `json:"name"`
	Picture string `json:"picture,omitempty"`
}

type identityClaims struct {
	accessType bool
	*marketJWTProfile
	GrantID  string  `json:"grant_id,omitempty"`
	ClientID string  `json:"client_id,omitempty"`
	Role     *string `json:"role,omitempty"`
	Scope    string  `json:"scope"`
	jwt.RegisteredClaims
}

func newIdentityJWTSigner(config DesktopJWTConfig) *identityJWTSigner {
	ttl := config.TTL
	if ttl <= 0 {
		ttl = 12 * time.Hour
	}
	signer := &identityJWTSigner{
		sessionScope:     strings.Join(append([]string{"profile"}, config.SessionServiceScopes...), " "),
		serviceAudience:  config.ServiceAudience,
		issuer:           strings.TrimSpace(config.Issuer),
		audiences:        normalizeJWTAudiences(config.Audiences),
		usePublicSubject: config.UsePublicSubject,
		keyID:            strings.TrimSpace(config.KeyID),
		ttl:              ttl,
	}
	if signer.serviceAudience == "" && len(signer.audiences) == 1 {
		signer.serviceAudience = signer.audiences[0]
	}
	if signer.keyID == "" {
		signer.keyID = "default"
	}
	key, err := loadJWTPrivateKey(config.PrivateKeyFile, config.PrivateKeyPEM)
	if err != nil {
		signer.err = err
		return signer
	}
	signer.privateKey = key
	return signer
}

func normalizeJWTAudiences(values []string) []string {
	seen := map[string]bool{}
	audiences := make([]string, 0, len(values))
	for _, value := range values {
		for _, part := range strings.Split(value, ",") {
			part = strings.TrimSpace(part)
			if part == "" || seen[part] {
				continue
			}
			seen[part] = true
			audiences = append(audiences, part)
		}
	}
	return audiences
}

func loadJWTPrivateKey(filePath, pemValue string) (*rsa.PrivateKey, error) {
	filePath = strings.TrimSpace(filePath)
	pemValue = strings.TrimSpace(pemValue)
	if filePath != "" {
		content, err := os.ReadFile(filePath)
		if err != nil {
			return nil, fmt.Errorf("read SSO JWT private key: %w", err)
		}
		return parseJWTPrivateKeyPEM(string(content))
	}
	if pemValue == "" {
		return nil, errDesktopJWTNotConfigured
	}
	return parseJWTPrivateKeyPEM(strings.ReplaceAll(pemValue, `\n`, "\n"))
}

func parseJWTPrivateKeyPEM(value string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(value)))
	if block == nil {
		return nil, errors.New("SSO JWT private key PEM is invalid")
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse SSO JWT private key: %w", err)
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("SSO JWT private key must be RSA")
	}
	return key, nil
}

func (s *identityJWTSigner) configured() bool {
	return s != nil && s.err == nil && s.privateKey != nil && s.issuer != "" && len(s.audiences) > 0
}

func (s *identityJWTSigner) issue(role, subject string, now time.Time, displayName ...string) (identityJWTResult, error) {
	claims := identityClaims{}
	if role != "" && role != "user" {
		claims.Role = &role
	}
	if len(displayName) > 0 {
		claims.telemetryProfile(s.sessionScope, displayName[0])
	}
	return s.issueWithPolicy(claims, subject, now, s.audiences, s.sessionScope, s.ttl)
}

func (c *identityClaims) telemetryProfile(scope, name string) {
	if slices.Contains(strings.Fields(scope), "telemetry") {
		c.accessType = true
		c.marketJWTProfile = &marketJWTProfile{Name: name}
	}
}

func (s *identityJWTSigner) issueWithPolicy(
	claims identityClaims,
	subject string,
	now time.Time,
	audiences []string,
	scope string,
	ttl time.Duration,
) (identityJWTResult, error) {
	if s == nil || s.err != nil || s.privateKey == nil || s.issuer == "" {
		if s != nil && s.err != nil && !errors.Is(s.err, errDesktopJWTNotConfigured) {
			return identityJWTResult{}, s.err
		}
		return identityJWTResult{}, errDesktopJWTNotConfigured
	}
	audiences = normalizeJWTAudiences(audiences)
	if len(audiences) == 0 || ttl <= 0 {
		return identityJWTResult{}, errDesktopJWTNotConfigured
	}

	now = now.UTC()
	expiresAt := now.Add(ttl)
	jti, err := randomToken()
	if err != nil {
		return identityJWTResult{}, err
	}
	claims.Scope = scope
	claims.RegisteredClaims = jwt.RegisteredClaims{
		Issuer:    s.issuer,
		Subject:   subject,
		Audience:  jwt.ClaimStrings(audiences),
		ExpiresAt: jwt.NewNumericDate(expiresAt),
		NotBefore: jwt.NewNumericDate(now.Add(-5 * time.Second)),
		IssuedAt:  jwt.NewNumericDate(now),
		ID:        jti,
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = s.keyID
	if claims.accessType {
		token.Header["typ"] = "at+jwt"
	}
	signed, err := token.SignedString(s.privateKey)
	if err != nil {
		return identityJWTResult{}, err
	}
	return identityJWTResult{
		Token:     signed,
		Issuer:    s.issuer,
		Audiences: append([]string(nil), audiences...),
		Scope:     scope,
		ExpiresAt: expiresAt,
	}, nil
}
