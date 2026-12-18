package config

import (
	"errors"
	"fmt"
	"time"
)

type RateLimit struct {
	Requests int           `yaml:"requests"`
	Window   time.Duration `yaml:"window"`
}

type LoginPolicy struct {
	EmailCodeTTL     time.Duration `yaml:"email_code_ttl"`
	OAuthStateTTL    time.Duration `yaml:"oauth_state_ttl"`
	AdminLogin       RateLimit     `yaml:"admin_login"`
	EmailSendAddress RateLimit     `yaml:"email_send_address"`
	EmailSendIP      RateLimit     `yaml:"email_send_ip"`
	EmailVerify      RateLimit     `yaml:"email_verify"`
	PasswordIP       RateLimit     `yaml:"password_ip"`
	PasswordAddress  RateLimit     `yaml:"password_address"`
	GoogleStart      RateLimit     `yaml:"google_start"`
	WebAuthorize     RateLimit     `yaml:"web_authorize"`
}

func (p LoginPolicy) validate() error {
	if p.EmailCodeTTL <= 0 || p.EmailCodeTTL%time.Minute != 0 {
		return errors.New("login.email_code_ttl must be a positive whole number of minutes")
	}
	if p.OAuthStateTTL <= 0 || p.OAuthStateTTL%time.Second != 0 {
		return errors.New("login.oauth_state_ttl must be a positive whole number of seconds")
	}
	for name, limit := range map[string]RateLimit{
		"admin_login": p.AdminLogin, "google_start": p.GoogleStart, "web_authorize": p.WebAuthorize,
		"email_send_address": p.EmailSendAddress, "email_send_ip": p.EmailSendIP, "email_verify": p.EmailVerify,
		"password_ip": p.PasswordIP, "password_address": p.PasswordAddress,
	} {
		if limit.Requests <= 0 || limit.Window <= 0 || limit.Window%time.Second != 0 {
			return fmt.Errorf("login.%s requires a positive request limit and a window in whole seconds", name)
		}
	}
	return nil
}
