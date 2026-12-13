package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/linlay/zenmind-official-server/internal/auth"
	"github.com/linlay/zenmind-official-server/internal/config"
	"github.com/linlay/zenmind-official-server/internal/release"
)

func main() {
	if err := run(); err != nil {
		log.Printf("server stopped: %v", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	if cfg.SMTPPassword != "" && cfg.SMTPUsername == "" {
		log.Print("email delivery disabled: set SMTP_USERNAME alongside SMTP_PASSWORD")
	}
	oidc, err := config.OIDCClientsFromEnv()
	if err != nil {
		return err
	}
	webOIDCClient, err := auth.LoadWebOIDCClient(oidc.Web.ClientID, oidc.Web.RedirectURL, oidc.Web.StatusTokenFile, oidc.Web.OfflineGrantTokenFile, oidc.DesktopClientID)
	if err != nil {
		return err
	}

	legacyServiceToken, err := auth.LoadLegacyServiceToken(cfg.LegacyTokenFile)
	if err != nil {
		return err
	}
	if legacyServiceToken != "" && webOIDCClient != nil && (legacyServiceToken == webOIDCClient.StatusToken || legacyServiceToken == webOIDCClient.OfflineGrantToken) {
		return errors.New("Legacy service, offline grant and session status credentials must be distinct")
	}

	local, localErr := config.LocalGatewayRegistration()
	var localGateway *auth.WebOIDCClient
	if localErr == nil && local.ClientID != "" {
		localGateway, localErr = auth.LoadLocalGateway(local.ClientID, local.RedirectURL, local.StatusTokenFile, oidc.DesktopClientID, webOIDCClient, legacyServiceToken)
	}
	if localErr != nil {
		log.Print("local gateway OIDC disabled: invalid registration or credential")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	store, err := auth.OpenMySQL(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer store.Close()

	if err := store.EnsureSchema(ctx); err != nil {
		return err
	}
	if webOIDCClient != nil && webOIDCClient.OfflineGrantToken != "" {
		if err := store.CheckOfflineGrantSchema(ctx); err != nil {
			return err
		}
	}
	if err := auth.EnsureInitialAdmin(ctx, store, cfg.InitAdminEmail, cfg.InitAdminPassword); err != nil {
		return err
	}

	installerCatalog, err := release.OpenSQLite(ctx, cfg.SQLiteDBPath)
	if err != nil {
		return err
	}
	defer installerCatalog.Close()
	if err := installerCatalog.EnsureSchema(ctx); err != nil {
		return err
	}

	downloadStore, err := auth.OpenSQLiteDownloadStore(ctx, cfg.SQLiteDBPath)
	if err != nil {
		return err
	}
	defer downloadStore.Close()
	if err := downloadStore.EnsureSchema(ctx); err != nil {
		return err
	}

	updateFiles, err := release.OpenDirectoryUpdates(ctx, cfg.UpdatesDir, installerCatalog)
	if err != nil {
		return err
	}
	defer updateFiles.Close()

	policies := map[string]config.TokenPolicy{oidc.DesktopClientID: oidc.DesktopPolicy}
	if webOIDCClient != nil {
		policies[webOIDCClient.ClientID] = oidc.Web.Policy
	}
	if localGateway != nil {
		policies[localGateway.ClientID] = local.Policy
	}
	app := auth.NewServer(store, auth.ServerOptions{
		TokenPolicies:      policies,
		LocalIDTokenTTL:    local.IDTokenTTL,
		SSOHeaderPrefix:    cfg.SSOHeaderPrefix,
		LegacyHeaderPrefix: cfg.LegacyHeaderPrefix,
		WebOIDCClient:      webOIDCClient,
		LocalGateway:       localGateway,
		OfflineAccessTTL:   cfg.OfflineAccessTTL,
		LegacyServiceToken: legacyServiceToken,
		DesktopClientID:    oidc.DesktopClientID,
		DesktopIDTokenTTL:  oidc.DesktopIDTokenTTL,
		WebIDTokenTTL:      oidc.Web.IDTokenTTL,
		CookieName:         cfg.CookieName,
		CookieSecure:       cfg.CookieSecure,
		SessionTTL:         cfg.SessionTTL,
		TrustedProxyCIDRs:  cfg.TrustedProxyCIDRs,
		Google: auth.NewGoogleProvider(auth.GoogleProviderConfig{
			ClientID:        cfg.GoogleClientID,
			ClientSecret:    cfg.GoogleSecret,
			RedirectURL:     cfg.GoogleRedirectURL,
			DesktopClientID: cfg.GoogleDesktopID,
		}),
		AuthSuccessURL: cfg.AuthSuccessURL,
		AuthFailureURL: cfg.AuthFailureURL,
		AuthLoginURL:   cfg.AuthLoginURL,
		AvatarProxy: auth.AvatarProxyConfig{
			UserAgent:      cfg.BrandName + "-Avatar-Proxy/1.0",
			Enabled:        cfg.AvatarProxyEnabled,
			PublicOrigin:   cfg.AuthPublicOrigin,
			AllowedOrigins: cfg.AvatarUpstreamOrigins,
			CacheDir:       cfg.AvatarCacheDir,
			CacheTTL:       cfg.AvatarCacheTTL,
			FetchTimeout:   cfg.AvatarFetchTimeout,
			MaxBytes:       cfg.AvatarMaxBytes,
		},
		SSOBridgeToken:     cfg.SSOBridgeToken,
		DesktopSSOProvider: cfg.DesktopSSOProvider,
		DesktopTicketTTL:   cfg.DesktopSSOTicketTTL,
		DesktopJWT: auth.DesktopJWTConfig{
			PrivateKeyFile:   cfg.SSOJWTPrivateKeyFile,
			PrivateKeyPEM:    cfg.SSOJWTPrivateKeyPEM,
			Issuer:           cfg.SSOJWTIssuer,
			Audiences:        cfg.SSOJWTAudiences,
			ServiceAudience:  cfg.ServiceAudience,
			UsePublicSubject: cfg.SSOJWTSubjectFormat == "uuid",
			KeyID:            cfg.SSOJWTKeyID,
			TTL:              cfg.SSOJWTTTL,
		},
		MarketServerURL:   cfg.MarketServerURL,
		MarketProxyToken:  cfg.MarketProxyToken,
		MarketJWTAudience: cfg.MarketJWTAudience,
		MarketJWTTTL:      cfg.MarketJWTTTL,
		InstallerCatalog:  installerCatalog,
		DesktopUpdates:    updateFiles,
		DownloadStore:     downloadStore,
		Mailer: auth.NewSMTPMailer(auth.SMTPMailerConfig{
			BrandName: cfg.BrandName,
			Host:      cfg.SMTPHost,
			Port:      cfg.SMTPPort,
			Username:  cfg.SMTPUsername,
			Password:  cfg.SMTPPassword,
			From:      cfg.SMTPFrom,
		}),
	})
	server := &http.Server{
		Addr:              cfg.Addr,
		Handler:           app.Routes(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("%s API listening on %s", cfg.BrandName, cfg.Addr)
		errCh <- server.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			return err
		}
		return nil
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}
