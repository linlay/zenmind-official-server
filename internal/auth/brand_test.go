package auth

import (
	"mime"
	"net/http/httptest"
	"net/mail"
	"strings"
	"testing"
)

func TestConfiguredBridgeAndHeaderFiltering(t *testing.T) {
	s := NewServer(newMemoryStore(), ServerOptions{SSOHeaderPrefix: "X-Example", LegacyHeaderPrefix: "X-Old", SSOBridgeToken: "test"})
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("X-Old-SSO-Bridge-Token", "test")
	if s.isTrustedSsoBridgeRequest(r) {
		t.Fatal("legacy namespace accepted for login")
	}
	r.Header.Set("X-Example-SSO-Bridge-Token", "test")
	if !s.isTrustedSsoBridgeRequest(r) {
		t.Fatal("configured namespace ignored")
	}
	for _, ns := range []string{"X-Example", "X-Old"} {
		for _, suffix := range []string{"-User-ID", "-User-Email", "-User-Role", "-Market-Proxy-Token"} {
			r.Header.Set(ns+suffix, "test")
		}
	}
	s.stripIdentityHeaders(r.Header)
	if len(r.Header) != 0 {
		t.Fatal("identity headers leaked")
	}
}

func TestMissingBridgeNamespaceDoesNotAuthenticate(t *testing.T) {
	s := NewServer(newMemoryStore(), ServerOptions{LegacyHeaderPrefix: "X-Old", SSOBridgeToken: "test"})
	r := httptest.NewRequest("GET", "/", nil)
	for _, prefix := range []string{"X-Old", "X-Site", ""} {
		r.Header.Set(prefix+"-SSO-Bridge-Token", "test")
	}
	if s.isTrustedSsoBridgeRequest(r) {
		t.Fatal("accepted a bridge token without an active namespace")
	}
}

func TestBrandedMailHeaders(t *testing.T) {
	const name = "示例 Site"
	m := NewSMTPMailer(SMTPMailerConfig{BrandName: name, Host: "smtp.example.test", Username: "sender@example.test", Password: "test"}).(SMTPMailer)
	msg, err := mail.ReadMessage(strings.NewReader(m.message("to@example.test", name+" password changed", "body")))
	if err != nil {
		t.Fatal(err)
	}
	from, err := mail.ParseAddress(msg.Header.Get("From"))
	if err != nil || from.Name != name || from.Address != "sender@example.test" {
		t.Fatal("invalid sender", err)
	}
	subject, err := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
	if err != nil || subject != name+" password changed" {
		t.Fatal("invalid subject", err)
	}
}
