package auth

import (
	"context"
	"crypto/tls"
	"fmt"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"time"
)

type Mailer interface {
	SendPasswordChanged(context.Context, string) error
	SendEmailCode(ctx context.Context, to, code, purpose string, ttl time.Duration) error
}

type SMTPMailerConfig struct {
	BrandName string
	Host      string
	Port      string
	Username  string
	Password  string
	From      string
}

type SMTPMailer struct {
	brand    string
	host     string
	port     string
	username string
	password string
	from     string
}

func NewSMTPMailer(cfg SMTPMailerConfig) Mailer {
	host := strings.TrimSpace(cfg.Host)
	port := strings.TrimSpace(cfg.Port)
	if port == "" {
		port = "587"
	}
	from := strings.TrimSpace(cfg.From)
	if from == "" {
		from = strings.TrimSpace(cfg.Username)
	}
	if host == "" || from == "" || strings.TrimSpace(cfg.Username) == "" || strings.TrimSpace(cfg.Password) == "" {
		return disabledMailer{}
	}
	return SMTPMailer{
		brand:    cfg.BrandName,
		host:     host,
		port:     port,
		username: strings.TrimSpace(cfg.Username),
		password: cfg.Password,
		from:     from,
	}
}

func (m SMTPMailer) SendEmailCode(ctx context.Context, to, code, purpose string, ttl time.Duration) error {
	action := map[string]string{"register": "create your account", "set": "set your password", "reset": "reset your password"}[purpose]
	if action == "" {
		action = "sign in"
	}
	expiry := fmt.Sprintf("%d minutes", ttl/time.Minute)
	if ttl == time.Minute {
		expiry = "1 minute"
	}
	return m.send(ctx, to, "Your "+m.brand+" verification code", fmt.Sprintf("Use %s to %s on %s. This code expires in %s. Never share it. If you did not request it, ignore this email.", code, action, m.brand, expiry))
}

func (m SMTPMailer) SendPasswordChanged(ctx context.Context, to string) error {
	return m.send(ctx, to, m.brand+" password changed", fmt.Sprintf("Your %[1]s password was just changed. If this was not you, reset it immediately on the %[1]s website.", m.brand))
}

func (m SMTPMailer) send(ctx context.Context, to, subject, body string) error {
	to = normalizeEmail(to)
	if to == "" {
		return fmt.Errorf("recipient email is empty")
	}

	addr := net.JoinHostPort(m.host, m.port)
	message := m.message(to, subject, body)

	dialer := net.Dialer{Timeout: 10 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
		return err
	}

	client, err := smtp.NewClient(conn, m.host)
	if err != nil {
		return err
	}
	defer client.Close()

	if ok, _ := client.Extension("STARTTLS"); ok {
		if err := client.StartTLS(&tls.Config{ServerName: m.host, MinVersion: tls.VersionTLS12}); err != nil {
			return err
		}
	}
	if err := client.Auth(smtp.PlainAuth("", m.username, m.password, m.host)); err != nil {
		return err
	}
	if err := client.Mail(m.from); err != nil {
		return err
	}
	if err := client.Rcpt(to); err != nil {
		return err
	}
	writer, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := writer.Write([]byte(message)); err != nil {
		_ = writer.Close()
		return err
	}
	if err := writer.Close(); err != nil {
		return err
	}
	return client.Quit()
}

type disabledMailer struct{}

func (disabledMailer) SendEmailCode(context.Context, string, string, string, time.Duration) error {
	return fmt.Errorf("email delivery is not configured")
}

func (disabledMailer) SendPasswordChanged(context.Context, string) error {
	return fmt.Errorf("email not configured")
}

func (m SMTPMailer) message(to, subject, body string) string {
	return strings.Join([]string{
		"From: " + (&mail.Address{Name: m.brand, Address: m.from}).String(),
		"To: " + to,
		"Subject: " + mime.QEncoding.Encode("utf-8", subject),
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=UTF-8",
		"",
		body,
	}, "\r\n")

}
