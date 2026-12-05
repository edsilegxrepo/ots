// The OTS Main Server Entrypoint
//
// Objectives:
// - Initializes OTS HTTP server configuration, CLI flags, TLS hardening, and storage drivers.
// - Bootstraps embedded Vue 3 frontend single-page application assets and CSP security policy.
// - Provides graceful server shutdown signal listeners for clean database and connection flushes.
//
// Core Components:
// - main: Server entrypoint initializing flags, storage, HTTP router, listener, and signal traps.
// - parseFlags: Command line parameter loader for storage drivers, ports, TLS certs, and logs.
// - hardenListener: Network socket hardening forcing loopback binding when TLS is unconfigured.
// - defaultCSP: Content Security Policy header builder protecting frontend script execution.
//
// Data Flow:
// 1. main() -> parseFlags() -> Instantiates storage driver (sqlite/badger/memory/redis/memcached).
// 2. Registers REST API routes and static asset handlers -> Listens on TCP port.
// 3. SIGTERM/SIGINT -> Gracefully shuts down HTTP server and closes DB handles.
package main

import (
	"context"
	"crypto/rand"
	"embed"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/edsilegxrepo/ots/pkg/audit"
	"github.com/edsilegxrepo/ots/pkg/auth"
	"github.com/edsilegxrepo/ots/pkg/customization"
	"github.com/edsilegxrepo/ots/pkg/metrics"
	"github.com/edsilegxrepo/ots/pkg/secsecrets"
	"github.com/edsilegxrepo/ots/pkg/storage/factory"
	redisstorage "github.com/edsilegxrepo/ots/pkg/storage/redis"
)

const (
	scriptNonceSize         = 32
	defaultLogFileMode      = 0o644
	defaultSecretExpirySec  = 86400
	serverHeaderTimeout     = 5 * time.Second
	serverIOTimeout         = 2 * time.Minute
	serverIdleTimeout       = 120 * time.Second
	serverShutdownGrace     = 10 * time.Second
	smtpStartupProbeTimeout = 5 * time.Second
	defaultSMTPFlagPort     = 587
	maxHTTPHeaderBytes      = 1 << 20 // 1 MiB
	ExitSuccess             = 0
	ExitConfigError         = 2
	ExitNetworkError        = 3
	ExitStorageError        = 4
	ExitAuthError           = 5
	ExitFileIOError         = 6
)

type serverConfig struct {
	Customize               string `flag:"customize" default:"" description:"Customize-File to load"`
	Listen                  string `flag:"listen" default:":3000" description:"IP/Port to listen on"`
	LogRequests             bool   `flag:"log-requests" default:"true" description:"Enable request logging"`
	LogLevel                string `flag:"log-level" default:"info" description:"Set log level (debug, info, warning, error)"`
	LogFilePath             string `flag:"log-file-path" default:"" description:"Path to file for appending log output (e.g. /var/log/ots.log)"`
	LogFormat               string `flag:"log-format" default:"text" description:"Set log output format (text, json, ndjson)"`
	AuditLogPath            string `flag:"log" default:"" description:"Path to append-only NDJSON audit log file"`
	AuditLogBufferSize      int    `flag:"log-buffer-size" default:"10000" description:"Asynchronous audit event buffer capacity"`
	AuditFailClosed         bool   `flag:"audit-fail-closed" default:"false" description:"Reject requests with 503 if audit log buffer is full or write fails"`
	SecretExpiry            int64  `flag:"secret-expiry" default:"86400" description:"Maximum expiry of the stored secrets in seconds"`
	StorageType             string `flag:"storage-type" default:"mem" description:"Storage to use for putting secrets to"`
	VersionAndExit          bool   `flag:"version" default:"false" description:"Print version information and exit"`
	EnableTLS               bool   `flag:"enable-tls" default:"false" description:"Enable HTTPS/TLS"`
	CertFile                string `flag:"cert-file" default:"" description:"Path to the TLS certificate file"`
	KeyFile                 string `flag:"key-file" default:"" description:"Path to the TLS private key file"`
	IAMConfigFile           string `flag:"iam-config" default:"" description:"Path to iam.yaml configuration file"`
	MasterKeyFile           string `flag:"master-key-file" default:"" description:"Path to SecretProtector master key file"`
	RequireEncryptedSecrets bool   `flag:"require-encrypted-secrets" default:"false" description:"Require v1:gcm: encryption for all configured secrets"`
	masterKeyFileSet        bool
	UserRateLimit           int    `flag:"user-rate-limit" default:"0" description:"Maximum secret creations per minute per authenticated user (0 = disabled or IAM policy)"`
	SMTPEnabled             bool   `flag:"smtp-enabled" default:"false" description:"Enable standalone server-side Dual-Channel (#secret_id only) SMTP notifications"`
	SMTPHost                string `flag:"smtp-host" default:"" description:"SMTP relay host"`
	SMTPPort                int    `flag:"smtp-port" default:"587" description:"SMTP relay port"`
	SMTPUsername            string `flag:"smtp-username" default:"" description:"Optional SMTP AUTH username (omit for subnet-based NO-AUTH relay)"`
	SMTPPassword            string `flag:"smtp-password" default:"" description:"Optional SMTP AUTH password"` //#nosec:G117 // CLI/env SMTP credential
	SMTPFrom                string `flag:"smtp-from" default:"" description:"SMTP From sender address"`
	SMTPBaseURL             string `flag:"smtp-external-base-url" default:"" description:"Canonical HTTPS base URL used in Channel-1 emails"`
	SMTPAllowedDomains      string `flag:"smtp-allowed-domains" default:"" description:"Comma-separated recipient domain allowlist"`
	SMTPAllowUnauth         bool   `flag:"smtp-allow-unauthenticated" default:"false" description:"Allow /api/notify/email without OTS login when IAM is enabled"`
	SMTPAllowOpenRcpts      bool   `flag:"smtp-allow-open-recipients" default:"false" description:"Allow unauthenticated SMTP without allowedRecipientDomains (open relay risk)"`
	SMTPRequireTLS          bool   `flag:"smtp-require-tls" default:"false" description:"Require STARTTLS or ImplicitTLS even when SMTP AUTH is disabled"`
	SMTPImplicitTLS         bool   `flag:"smtp-implicit-tls" default:"false" description:"Connect to SMTP relay over implicit TLS (SMTPS port 465)"`
	SMTPInsecureTLS         bool   `flag:"smtp-allow-insecure-tls" default:"false" description:"Skip SMTP TLS certificate verification (lab/self-signed relays only)"`
}

// Server encapsulates runtime HTTP dependencies without relying on implicit package state inside handlers.
type Server struct {
	cfg             serverConfig
	cust            customization.Customize
	assets          fsStack
	indexTpl        *template.Template
	api             *APIServer
	logger          *slog.Logger
	metricsNets     []*net.IPNet
	resolvedIAMCfg  *auth.IAMConfig
	secretsResolved bool
}

type resolvedRuntimeSecrets struct {
	iamCfg       *auth.IAMConfig
	redisCreds   redisstorage.Credentials
	smtpPassword string //#nosec:G117 // Unwrapped runtime credential
}

var (
	cfg serverConfig

	assets            fsStack
	overlayRootHandle *os.Root
	cust              customization.Customize
	indexTpl          *template.Template

	version = "dev"

	errFileIO = errors.New("file I/O error")
)

//go:embed frontend/*
var embeddedAssets embed.FS

func defaultCSP() CSP {
	c := CSP{}

	c.Add("base-uri", CSPSrcSelf)
	c.Add("default-src", CSPSrcNone)
	c.Add("connect-src", CSPSrcSelf)
	c.Add("font-src", CSPSrcSelf)
	c.Add("img-src", CSPSrcSelf)
	c.Add("img-src", CSPSrcSchemeData)
	c.Add("script-src", CSPSrcSelf)
	c.Add("style-src", CSPSrcSelf)

	return c
}

func parseLogLevel(level string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug", "trace":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error", "fatal", "panic":
		return slog.LevelError, nil
	default:
		return 0, fmt.Errorf("not a valid log level: %q", level)
	}
}

func newSlogLogger(w io.Writer, format string, level slog.Level) *slog.Logger {
	if w == nil {
		w = os.Stderr
	}
	opts := &slog.HandlerOptions{Level: level}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "json", "ndjson":
		return slog.New(slog.NewJSONHandler(w, opts))
	default:
		return slog.New(slog.NewTextHandler(w, opts))
	}
}

//nolint:revive // enableTLS parameter is a deliberate configuration control flag for socket hardening
func hardenListener(listen string, enableTLS bool, logger *slog.Logger) string {
	log := ensureLogger(logger)
	if !enableTLS {
		if listen != ":3000" {
			// User explicitly specified custom --listen (e.g. for Docker, K8s, or external reverse proxy)
			host, _, err := net.SplitHostPort(listen)
			if err == nil && (host == "" || host == "0.0.0.0" || host == "::") {
				log.Warn("TLS is disabled while listening on a wildcard interface. Ensure an upstream reverse proxy terminates HTTPS.", "listen", listen)
			}
			return listen
		}
		// Unset/default listener: harden to loopback 127.0.0.1:3000 by default
		log.Info("TLS not enabled: hardening default HTTP listener to loopback 127.0.0.1:3000", "listen", "127.0.0.1:3000")
		return "127.0.0.1:3000"
	}
	return listen
}

func parseFlags() error {
	flagSet := flag.NewFlagSet("ots", flag.ContinueOnError)
	flagSet.StringVar(&cfg.Customize, "customize", getEnvOrDefault("CUSTOMIZE", ""), "Customize-File to load")
	flagSet.StringVar(&cfg.Listen, "listen", getEnvOrDefault("LISTEN", ":3000"), "IP/Port to listen on")
	flagSet.BoolVar(&cfg.LogRequests, "log-requests", getEnvOrDefaultBool("LOG_REQUESTS", true), "Enable request logging")
	flagSet.StringVar(&cfg.LogLevel, "log-level", getEnvOrDefault("LOG_LEVEL", "info"), "Set log level")
	flagSet.StringVar(&cfg.LogFilePath, "log-file-path", getEnvOrDefault("LOG_FILE_PATH", ""), "Path to file for appending log output")
	flagSet.StringVar(&cfg.LogFormat, "log-format", getEnvOrDefault("LOG_FORMAT", "text"), "Set log output format")
	flagSet.StringVar(&cfg.AuditLogPath, "log", getEnvOrDefault("OTS_AUDIT_LOG", ""), "Path to append-only NDJSON audit log file")
	flagSet.IntVar(&cfg.AuditLogBufferSize, "log-buffer-size", int(getEnvOrDefaultInt64("OTS_LOG_BUFFER_SIZE", audit.DefaultBufferSize)), "Asynchronous audit event buffer capacity")
	flagSet.BoolVar(&cfg.AuditFailClosed, "audit-fail-closed", getEnvOrDefaultBool("OTS_AUDIT_FAIL_CLOSED", false), "Reject requests if audit log buffer is full or write fails")
	flagSet.Int64Var(&cfg.SecretExpiry, "secret-expiry", getEnvOrDefaultInt64("SECRET_EXPIRY", defaultSecretExpirySec), "Maximum expiry in seconds")
	flagSet.StringVar(&cfg.StorageType, "storage-type", getEnvOrDefault("STORAGE_TYPE", "mem"), "Storage engine type")
	flagSet.BoolVar(&cfg.VersionAndExit, "version", false, "Print version information and exit")
	flagSet.BoolVar(&cfg.EnableTLS, "enable-tls", getEnvOrDefaultBool("ENABLE_TLS", false), "Enable HTTPS/TLS")
	flagSet.StringVar(&cfg.CertFile, "cert-file", getEnvOrDefault("CERT_FILE", ""), "Path to TLS cert")
	flagSet.StringVar(&cfg.KeyFile, "key-file", getEnvOrDefault("KEY_FILE", ""), "Path to TLS key")
	flagSet.StringVar(&cfg.IAMConfigFile, "iam-config", getEnvOrDefault("IAM_CONFIG", ""), "Path to IAM config file")
	flagSet.StringVar(&cfg.MasterKeyFile, "master-key-file", "", "Path to SecretProtector master key file")
	flagSet.BoolVar(&cfg.RequireEncryptedSecrets, "require-encrypted-secrets", getEnvOrDefaultBool(secsecrets.StrictEnv, false), "Require v1:gcm: encryption for all configured secrets")
	flagSet.IntVar(&cfg.UserRateLimit, "user-rate-limit", int(getEnvOrDefaultInt64("OTS_USER_RATE_LIMIT", 0)), "Maximum secret creations per minute per authenticated user")
	flagSet.BoolVar(&cfg.SMTPEnabled, "smtp-enabled", getEnvOrDefaultBool("SMTP_ENABLED", false), "Enable standalone server-side Dual-Channel SMTP notifications")
	flagSet.StringVar(&cfg.SMTPHost, "smtp-host", getEnvOrDefault("SMTP_HOST", ""), "SMTP relay host")
	flagSet.IntVar(&cfg.SMTPPort, "smtp-port", int(getEnvOrDefaultInt64("SMTP_PORT", defaultSMTPFlagPort)), "SMTP relay port")
	flagSet.StringVar(&cfg.SMTPUsername, "smtp-username", getEnvOrDefault("SMTP_USERNAME", ""), "Optional SMTP AUTH username")
	flagSet.StringVar(&cfg.SMTPPassword, "smtp-password", "", "Optional SMTP AUTH password (or set SMTP_PASSWORD env var)")
	flagSet.StringVar(&cfg.SMTPFrom, "smtp-from", getEnvOrDefault("SMTP_FROM", ""), "SMTP From sender address")
	flagSet.StringVar(&cfg.SMTPBaseURL, "smtp-external-base-url", getEnvOrDefault("SMTP_EXTERNAL_BASE_URL", ""), "Canonical HTTPS base URL for Channel-1 links")
	flagSet.StringVar(&cfg.SMTPAllowedDomains, "smtp-allowed-domains", getEnvOrDefault("SMTP_ALLOWED_RECIPIENT_DOMAINS", ""), "Comma-separated recipient domain allowlist")
	flagSet.BoolVar(&cfg.SMTPAllowUnauth, "smtp-allow-unauthenticated", getEnvOrDefaultBool("SMTP_ALLOW_UNAUTHENTICATED", false), "Allow /api/notify/email without OTS user login")
	flagSet.BoolVar(&cfg.SMTPAllowOpenRcpts, "smtp-allow-open-recipients", getEnvOrDefaultBool("SMTP_ALLOW_OPEN_RECIPIENTS", false), "Allow unauthenticated SMTP without allowedRecipientDomains")
	flagSet.BoolVar(&cfg.SMTPRequireTLS, "smtp-require-tls", getEnvOrDefaultBool("SMTP_REQUIRE_TLS", false), "Require STARTTLS/ImplicitTLS even without SMTP AUTH")
	flagSet.BoolVar(&cfg.SMTPImplicitTLS, "smtp-implicit-tls", getEnvOrDefaultBool("SMTP_IMPLICIT_TLS", false), "Use implicit TLS (SMTPS) for SMTP relay")
	flagSet.BoolVar(&cfg.SMTPInsecureTLS, "smtp-allow-insecure-tls", getEnvOrDefaultBool("SMTP_ALLOW_INSECURE_TLS", false), "Skip SMTP TLS certificate verification")

	if !flag.Parsed() {
		if err := flagSet.Parse(os.Args[1:]); err != nil {
			return fmt.Errorf("parsing flags: %w", err)
		}
		var smtpPassSet bool
		flagSet.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "master-key-file":
				cfg.masterKeyFileSet = true
			case "smtp-password":
				smtpPassSet = true
			}
		})
		if !cfg.masterKeyFileSet {
			cfg.MasterKeyFile = getEnvOrDefault(secsecrets.KeyFileEnv, "")
		}
		if !smtpPassSet {
			cfg.SMTPPassword = os.Getenv("SMTP_PASSWORD")
		}
	}
	return nil
}

func getEnvOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func getEnvOrDefaultBool(key string, fallback bool) bool {
	if v := os.Getenv(key); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return fallback
}

func getEnvOrDefaultInt64(key string, fallback int64) int64 {
	if v := os.Getenv(key); v != "" {
		if i, err := strconv.ParseInt(v, 10, 64); err == nil {
			return i
		}
	}
	return fallback
}

func initApp() (*os.File, *slog.Logger, error) {
	if err := parseFlags(); err != nil {
		return nil, nil, err
	}

	level, err := parseLogLevel(cfg.LogLevel)
	if err != nil {
		return nil, nil, fmt.Errorf("parsing log-level: %w", err)
	}

	var logFile *os.File
	logOut := io.Writer(os.Stderr)
	if cfg.LogFilePath != "" {
		// #nosec G302 -- Log file permissions 0644 are standard for server logging
		logFile, err = os.OpenFile(cfg.LogFilePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, defaultLogFileMode)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: opening log-file-path %q: %w", errFileIO, cfg.LogFilePath, err)
		}
		logOut = logFile
	}

	logger := newSlogLogger(logOut, cfg.LogFormat, level)

	// Register .woff2 explicitly so FROM scratch containers serve web fonts cleanly under nosniff
	_ = mime.AddExtensionType(".woff2", "font/woff2")

	if cust, err = customization.LoadWithLogger(cfg.Customize, logger); err != nil {
		if logFile != nil {
			_ = logFile.Close()
		}
		return nil, nil, fmt.Errorf("loading customizations: %w", err)
	}

	frontendFS, err := fs.Sub(embeddedAssets, "frontend")
	if err != nil {
		if logFile != nil {
			_ = logFile.Close()
		}
		return nil, nil, fmt.Errorf("creating sub-fs for assets: %w", err)
	}
	assets = fsStack{frontendFS}

	if cust.OverlayFSPath != "" {
		overlayRoot, err := os.OpenRoot(cust.OverlayFSPath)
		if err != nil {
			if logFile != nil {
				_ = logFile.Close()
			}
			return nil, nil, fmt.Errorf("%w: opening overlay-fs path %q: %w", errFileIO, cust.OverlayFSPath, err)
		}
		overlayRootHandle = overlayRoot
		assets = append(fsStack{overlayRoot.FS()}, assets...)
	}

	cfg.Listen = hardenListener(cfg.Listen, cfg.EnableTLS, logger)

	return logFile, logger, nil
}

func loadIndexTemplate() (*template.Template, error) {
	source, err := assets.ReadFile("index.html")
	if err != nil {
		return nil, fmt.Errorf("reading index.html template: %w", err)
	}
	tpl, err := template.New("index.html").Funcs(tplFuncs).Parse(string(source))
	if err != nil {
		return nil, fmt.Errorf("parsing index.html template: %w", err)
	}
	return tpl, nil
}

func run() int {
	logFile, logger, err := initApp()
	if err != nil {
		newSlogLogger(os.Stderr, cfg.LogFormat, slog.LevelInfo).Error("initializing app", "error", err)
		if errors.Is(err, errFileIO) {
			return ExitFileIOError
		}
		return ExitConfigError
	}
	if logFile != nil {
		defer closeLogFile(logFile)
	}

	if overlayRootHandle != nil {
		defer func() {
			_ = overlayRootHandle.Close()
			overlayRootHandle = nil
		}()
	}

	if cfg.VersionAndExit {
		logger.Info("ots", "version", version)
		return ExitSuccess
	}

	if cfg.EnableTLS && (cfg.CertFile == "" || cfg.KeyFile == "") {
		logger.Error("TLS is enabled but cert-file or key-file is not provided")
		return ExitConfigError
	}

	indexTpl, err = loadIndexTemplate()
	if err != nil {
		logger.Error("loading index.html Go template", "error", err)
		return ExitConfigError
	}

	return startAndServe(logger)
}

func closeLogFile(logFile *os.File) {
	if closeErr := logFile.Close(); closeErr != nil {
		slog.New(slog.NewTextHandler(os.Stderr, nil)).Error("closing log file", "error", closeErr)
	}
}

func startAndServe(logger *slog.Logger) int {
	log := ensureLogger(logger)
	collector := metrics.New()

	runtimeSecrets, exitCode, secErr := resolveStartupSecrets(cfg)
	if secErr != nil {
		log.Error("resolving encrypted configuration secrets", "error", secErr)
		return exitCode
	}

	store, err := getStorageWithRedisCredentials(cfg.StorageType, runtimeSecrets.redisCreds)
	if err != nil {
		log.Error("initializing storage", "error", err)
		if errors.Is(err, secsecrets.ErrEncryptedRedisURL) || errors.Is(err, secsecrets.ErrPlaintextSecret) {
			return ExitAuthError
		}
		return ExitStorageError
	}
	defer func() {
		if cl, ok := store.(io.Closer); ok {
			if closeErr := cl.Close(); closeErr != nil {
				log.Error("closing storage backend", "error", closeErr)
			}
		}
	}()

	auditLog, auditCode, auditErr := initServerAuditLog(log, collector)
	if auditErr != nil {
		log.Error("initializing NDJSON audit log", "path", cfg.AuditLogPath, "error", auditErr)
		return auditCode
	}
	if auditLog != nil {
		defer func() {
			if closeErr := auditLog.Close(); closeErr != nil {
				log.Error("closing audit log cleanly", "error", closeErr)
			}
		}()
	}

	api := NewAPIWithLogger(store, collector, log)
	defer func() { _ = api.Close() }()
	if auditLog != nil {
		api.SetAuditLogPath(cfg.AuditLogPath)
		api.SetAuditLogger(auditLog)
	}

	hdl, exitCode, err := setupHTTPHandlerWithSecrets(api, runtimeSecrets)
	if err != nil {
		log.Error("configuring HTTP handler and IAM auth", "error", err)
		return exitCode
	}

	server := &http.Server{
		Addr:              cfg.Listen,
		Handler:           hdl,
		ReadHeaderTimeout: serverHeaderTimeout,
		ReadTimeout:       serverIOTimeout,
		WriteTimeout:      serverIOTimeout,
		IdleTimeout:       serverIdleTimeout,
		MaxHeaderBytes:    maxHTTPHeaderBytes,
	}

	rootCtx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)

	var bgWG sync.WaitGroup
	launchStartupSMTPProbe(rootCtx, api, &bgWG, log)
	bgWG.Go(func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-rootCtx.Done():
				return
			case <-ticker.C:
				updateStoredSecretsCount(store, collector, log)
				api.reconcileStorageBytes()
			}
		}
	})
	defer func() {
		stopSignals()
		bgWG.Wait()
	}()

	return serveAndShutdown(rootCtx, server, stopSignals, log)
}

func launchStartupSMTPProbe(rootCtx context.Context, api *APIServer, bgWG *sync.WaitGroup, log *slog.Logger) {
	if api == nil {
		return
	}
	api.notifyMu.RLock()
	startupMailer := api.smtpMailer
	api.notifyMu.RUnlock()
	if startupMailer == nil {
		return
	}
	bgWG.Go(func() {
		probeCtx, probeCancel := context.WithTimeout(rootCtx, smtpStartupProbeTimeout)
		defer probeCancel()
		if res, probeErr := startupMailer.TestConnection(probeCtx, ""); probeErr != nil {
			log.Warn("SMTP relay startup connectivity check failed", "error", probeErr)
		} else {
			log.Info("SMTP relay startup connectivity check succeeded", "host", res.Host, "port", res.Port, "tls_mode", res.TLSMode, "authenticated", res.Authenticated)
		}
	})
}

func serveAndShutdown(rootCtx context.Context, server *http.Server, stopSignals context.CancelFunc, logger *slog.Logger) int {
	log := ensureLogger(logger)
	serveErrCh := make(chan error, 1)
	go func() {
		log.Info("ots started",
			"secret_expiry", time.Duration(cfg.SecretExpiry)*time.Second,
			"version", version,
		)

		var serveErr error
		if cfg.EnableTLS {
			log.Info("Starting HTTPS server", "listen", cfg.Listen)
			serveErr = server.ListenAndServeTLS(cfg.CertFile, cfg.KeyFile)
		} else {
			log.Info("Starting HTTP server", "listen", cfg.Listen)
			serveErr = server.ListenAndServe()
		}

		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			serveErrCh <- serveErr
		}
	}()

	select {
	case serveErr := <-serveErrCh:
		log.Error("HTTP server quit unexpectedly", "error", serveErr)
		stopSignals()
		return ExitNetworkError
	case <-rootCtx.Done():
		log.Info("Shutting down server gracefully...")
	}

	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(rootCtx), serverShutdownGrace)
	defer cancel()

	if shutdownErr := server.Shutdown(shutdownCtx); shutdownErr != nil {
		log.Error("Server forced to shutdown", "error", shutdownErr)
		return ExitNetworkError
	}

	log.Info("Server stopped cleanly")
	return ExitSuccess
}

func main() {
	os.Exit(run())
}

func newDefaultServer(api *APIServer) *Server {
	var logger *slog.Logger
	if api != nil {
		logger = api.logger
	}
	logger = ensureLogger(logger)
	return &Server{
		cfg:         cfg,
		cust:        cust,
		assets:      assets,
		indexTpl:    indexTpl,
		api:         api,
		logger:      logger,
		metricsNets: parseCIDRs(cust.MetricsAllowedSubnets, logger),
	}
}

func setupHTTPHandler(api *APIServer) (http.Handler, int, error) {
	return newDefaultServer(api).handler()
}

func setupHTTPHandlerWithSecrets(api *APIServer, runtimeSecrets resolvedRuntimeSecrets) (http.Handler, int, error) {
	srv := newDefaultServer(api)
	srv.cfg.SMTPPassword = runtimeSecrets.smtpPassword
	srv.resolvedIAMCfg = runtimeSecrets.iamCfg
	srv.secretsResolved = true
	return srv.handler()
}

func initServerAuditLog(log *slog.Logger, collector *metrics.Collector) (*audit.Logger, int, error) {
	if cfg.AuditLogPath == "" {
		return nil, ExitSuccess, nil
	}
	auditLog, err := audit.New(audit.Config{
		LogPath:    cfg.AuditLogPath,
		BufferSize: cfg.AuditLogBufferSize,
		FailClosed: cfg.AuditFailClosed,
		Logger:     log,
		OnDrop:     collector.CountAuditEventDropped,
	})
	if err != nil {
		return nil, ExitFileIOError, fmt.Errorf("creating audit logger: %w", err)
	}
	log.Info("Enterprise NDJSON audit logging enabled",
		"path", cfg.AuditLogPath,
		"buffer_size", auditLog.BufferSize(),
		"fail_closed", cfg.AuditFailClosed,
	)
	return auditLog, ExitSuccess, nil
}

func loadIAMConfigFile(path string) (auth.IAMConfig, error) {
	// #nosec G304 -- Operator-configured --iam-config YAML file path
	iamData, err := os.ReadFile(path)
	if err != nil {
		return auth.IAMConfig{}, fmt.Errorf("reading iam-config file '%s': %w", path, err)
	}
	iamCfg, err := auth.LoadIAMConfig(iamData)
	if err != nil {
		return auth.IAMConfig{}, fmt.Errorf("parsing iam-config YAML '%s': %w", path, err)
	}
	return iamCfg, nil
}

func buildSecSecretsOptions(sc serverConfig, iamCfg *auth.IAMConfig) secsecrets.Options {
	keyFile := strings.TrimSpace(sc.MasterKeyFile)
	explicit := keyFile != ""
	suppressEnvRef := sc.masterKeyFileSet && keyFile == ""
	if !explicit && !suppressEnvRef && iamCfg != nil {
		keyFile = strings.TrimSpace(iamCfg.MasterKeyFile)
	}
	return secsecrets.Options{
		MasterKeyFile:     keyFile,
		ExplicitKeyFile:   explicit,
		SuppressEnvKeyRef: suppressEnvRef,
		RequireEncrypted:  sc.RequireEncryptedSecrets || (iamCfg != nil && iamCfg.RequireEncryptedSecrets),
	}
}

func appendIAMSecretTargets(targets []secsecrets.FieldTarget, iamCfg *auth.IAMConfig) []secsecrets.FieldTarget {
	if iamCfg == nil {
		return targets
	}
	if envBindPW := os.Getenv("LDAP_BIND_PASSWORD"); envBindPW != "" {
		iamCfg.Connectors.LDAP.BindPassword = envBindPW
	}
	targets = append(targets,
		secsecrets.FieldTarget{
			Name:       "iam.connectors.ldap.bindPassword",
			Value:      &iamCfg.Connectors.LDAP.BindPassword,
			BytesValue: &iamCfg.Connectors.LDAP.BindPasswordBytes,
		},
		secsecrets.FieldTarget{Name: "iam.connectors.oidc.clientSecret", Value: &iamCfg.Connectors.OIDC.ClientSecret},
		secsecrets.FieldTarget{Name: "iam.notifications.smtp.password", Value: &iamCfg.Notifications.SMTP.Password},
		secsecrets.FieldTarget{Name: "iam.notifications.smtp.notifySigningSecret", Value: &iamCfg.Notifications.SMTP.NotifySigningSecret},
		secsecrets.FieldTarget{Name: "iam.notifications.readReceipts.signingSecret", Value: &iamCfg.Notifications.ReadReceipts.SigningSecret},
	)
	for i := range iamCfg.Notifications.Webhooks {
		targets = append(targets, secsecrets.FieldTarget{
			Name:  fmt.Sprintf("iam.notifications.webhooks[%d].secret", i),
			Value: &iamCfg.Notifications.Webhooks[i].Secret,
		})
	}
	return targets
}

func resolveStartupSecrets(sc serverConfig) (resolvedRuntimeSecrets, int, error) {
	out := resolvedRuntimeSecrets{smtpPassword: sc.SMTPPassword}
	if sc.IAMConfigFile != "" {
		loaded, err := loadIAMConfigFile(sc.IAMConfigFile)
		if err != nil {
			return resolvedRuntimeSecrets{}, ExitConfigError, err
		}
		out.iamCfg = &loaded
	}

	secOpts := buildSecSecretsOptions(sc, out.iamCfg)
	targets := []secsecrets.FieldTarget{
		{Name: "smtp-password", Value: &out.smtpPassword},
	}

	var redisPass, sentinelPass string
	if factory.IsRedisStorage(sc.StorageType) {
		redisPass = os.Getenv("REDIS_PASSWORD")
		sentinelPass = os.Getenv("REDIS_SENTINEL_PASSWORD")
		targets = append(targets,
			secsecrets.FieldTarget{Name: "REDIS_PASSWORD", Value: &redisPass},
			secsecrets.FieldTarget{Name: "REDIS_SENTINEL_PASSWORD", Value: &sentinelPass},
		)
	}
	targets = appendIAMSecretTargets(targets, out.iamCfg)

	if err := secsecrets.ResolveFields(context.Background(), secOpts, targets); err != nil {
		return resolvedRuntimeSecrets{}, ExitAuthError, fmt.Errorf("resolving protected secrets: %w", err)
	}

	out.redisCreds = redisstorage.Credentials{
		Password:            redisPass,
		HasPassword:         redisPass != "",
		SentinelPassword:    sentinelPass,
		HasSentinelPassword: sentinelPass != "",
		PreResolved:         true,
		SecSecrets:          secOpts,
	}
	return out, ExitSuccess, nil
}

func assetDelivery(w http.ResponseWriter, r *http.Request) {
	newDefaultServer(nil).assetDelivery(w, r)
}

func handleIndex(w http.ResponseWriter, r *http.Request) {
	newDefaultServer(nil).handleIndex(w, r)
}

func handleRobots(w http.ResponseWriter, r *http.Request) {
	newDefaultServer(nil).handleRobots(w, r)
}

func handleRemoveAcceptEncoding(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Del("Accept-Encoding")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) assetDelivery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "405 method not allowed", http.StatusMethodNotAllowed)
		return
	}

	assetName := strings.TrimLeft(r.URL.Path, "/")

	dot := strings.LastIndex(assetName, ".")
	if dot < 0 {
		// There are no assets with no dot in it
		http.Error(w, "404 not found", http.StatusNotFound)
		return
	}

	ext := assetName[dot:]
	assetData, err := s.assets.ReadFile(assetName)
	if err != nil {
		http.Error(w, "404 not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", mime.TypeByExtension(ext))
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// Safe: Serving static binary/text frontend asset bytes read from embedded filesystem
	// nosemgrep: go.lang.security.audit.xss.no-direct-write-to-responsewriter.no-direct-write-to-responsewriter
	if _, err = w.Write(assetData); err != nil { //#nosec:G705 // False positive
		ensureLogger(s.logger).Error("writing asset data", "error", err)
	}
}

func init() {
	_ = mime.AddExtensionType(".woff2", "font/woff2")
}

func (s *Server) configureAPIAuth(authMW *auth.AuthMiddleware, iamCfg auth.IAMConfig) {
	if s.api == nil {
		return
	}
	if !authMW.Enabled() {
		s.api.SetAuthMiddleware(authMW)
		return
	}
	active := authMW.ActiveConnectors()
	if slices.Contains(active, "local") || slices.Contains(active, "ldap") || slices.Contains(active, "oidc") {
		authMW.WithSessionStore(auth.NewSessionStoreForStorage(s.api.store, auth.DefaultSessionTTL))
		if slices.Contains(active, "oidc") {
			authMW.WithOIDCTxStore(auth.NewOIDCTxStoreForStorage(s.api.store))
		}
	}
	if s.api.audit != nil {
		authMW.WithAuditLogger(s.api.audit, getClientIP)
	}
	authMW.WithAuditObserver(s.api.publishWebhookEvent)
	userRateLimit := iamCfg.Policy.UserRateLimit
	if s.cfg.UserRateLimit > 0 {
		userRateLimit = s.cfg.UserRateLimit
	}
	userWindow := time.Minute
	if iamCfg.Policy.UserRateWindowSeconds > 0 {
		userWindow = time.Duration(iamCfg.Policy.UserRateWindowSeconds) * time.Second
	}
	s.api.ConfigureUserRateLimiter(userRateLimit, userWindow)
	s.api.SetAuthMiddleware(authMW)
}

func (s *Server) handleIndex(w http.ResponseWriter, _ *http.Request) {
	inlineContentNonce := make([]byte, scriptNonceSize)
	if _, err := rand.Read(inlineContentNonce); err != nil {
		ensureLogger(s.logger).Error("generating script nonce", "error", err)
		http.Error(w, "something went wrong", http.StatusInternalServerError)
		return
	}

	inlineContentNonceStr := base64.StdEncoding.EncodeToString(inlineContentNonce)

	policy := defaultCSP()
	policy.Add("script-src", CSPSrcNonce(inlineContentNonceStr))
	policy.Add("style-src", CSPSrcNonce(inlineContentNonceStr))

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", policy.ToHeaderValue())
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if s.cust.IsSearchIndexDisabled() {
		w.Header().Set("X-Robots-Tag", "noindex, nofollow, noarchive, nosnippet")
	}

	if err := s.indexTpl.Execute(w, struct {
		Customize          customization.Customize
		InlineContentNonce string
		MaxSecretExpiry    int64
		Version            string
	}{
		Customize:          s.cust,
		InlineContentNonce: inlineContentNonceStr,
		MaxSecretExpiry:    s.cfg.SecretExpiry,
		Version:            version,
	}); err != nil {
		ensureLogger(s.logger).Error("executing index template", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
}

func (s *Server) handleRobots(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if s.cust.IsSearchIndexDisabled() {
		w.Header().Set("X-Robots-Tag", "noindex, nofollow, noarchive, nosnippet")
		_, _ = fmt.Fprintln(w, "User-agent: *")
		_, _ = fmt.Fprintln(w, "Disallow: /")
		return
	}

	_, _ = fmt.Fprintln(w, "User-agent: *")
	_, _ = fmt.Fprintln(w, "Allow: /")
}

func (s *Server) handler() (http.Handler, int, error) {
	r := http.NewServeMux()

	if s.api != nil {
		s.api.MountAPI(r)

		metricsHandler := handleRemoveAcceptEncoding(s.api.collector.Handler())
		r.HandleFunc("GET /metrics", func(w http.ResponseWriter, req *http.Request) {
			if !requestInParsedSubnets(req, s.metricsNets, s.logger) {
				http.Error(w, "403 forbidden", http.StatusForbidden)
				return
			}
			metricsHandler.ServeHTTP(w, req)
		})
	}

	r.HandleFunc("GET /robots.txt", s.handleRobots)
	r.HandleFunc("GET /{$}", s.handleIndex)
	r.HandleFunc("/", s.assetDelivery)

	var hdl http.Handler = r

	if s.cfg.IAMConfigFile != "" {
		iamHdl, code, iamErr := s.setupIAMHandler(hdl)
		if iamErr != nil {
			return nil, code, iamErr
		}
		hdl = iamHdl
	} else {
		if !s.secretsResolved && s.cfg.SMTPPassword != "" {
			if err := secsecrets.ResolveFields(context.Background(), buildSecSecretsOptions(s.cfg, nil), []secsecrets.FieldTarget{
				{Name: "smtp-password", Value: &s.cfg.SMTPPassword},
			}); err != nil {
				return nil, ExitAuthError, fmt.Errorf("resolving protected SMTP secret: %w", err)
			}
			s.secretsResolved = true
		}
		if s.api != nil && (s.cfg.SMTPEnabled || strings.TrimSpace(s.cfg.SMTPHost) != "") {
			notifCfg := mergeNotificationsConfig(auth.NotificationsConfig{}, s.cfg)
			if notifyErr := s.api.ConfigureNotificationsWithAuth(notifCfg, false); notifyErr != nil {
				return nil, ExitConfigError, fmt.Errorf("configuring standalone SMTP notifications: %w", notifyErr)
			}
		}
	}

	hdl = http.NewCrossOriginProtection().Handler(hdl)

	hdl = s.securityHeadersMiddleware(hdl)
	hdl = gzipMiddleware(hdl)
	if s.cfg.LogRequests {
		hdl = httpLoggerMiddleware(hdl, s.logger)
	}

	return hdl, ExitSuccess, nil
}

func (s *Server) securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if s.cfg.EnableTLS {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) setupIAMHandler(next http.Handler) (http.Handler, int, error) {
	var iamCfg auth.IAMConfig
	if s.resolvedIAMCfg != nil {
		iamCfg = *s.resolvedIAMCfg
	} else {
		loaded, err := loadIAMConfigFile(s.cfg.IAMConfigFile)
		if err != nil {
			return nil, ExitConfigError, err
		}
		iamCfg = loaded
	}
	if !s.secretsResolved {
		secOpts := buildSecSecretsOptions(s.cfg, &iamCfg)
		targets := appendIAMSecretTargets([]secsecrets.FieldTarget{
			{Name: "smtp-password", Value: &s.cfg.SMTPPassword},
		}, &iamCfg)
		if err := secsecrets.ResolveFields(context.Background(), secOpts, targets); err != nil {
			return nil, ExitAuthError, fmt.Errorf("resolving protected IAM/SMTP secrets: %w", err)
		}
		s.secretsResolved = true
	}
	localAuth, err := resolveLocalAuthenticator(iamCfg, s.logger)
	if err != nil {
		return nil, ExitAuthError, err
	}
	authMW, err := auth.NewAuthMiddlewareWithLogger(iamCfg, localAuth, s.logger)
	iamCfg.Connectors.LDAP.BindPassword = ""
	secsecrets.ZeroBuffer(iamCfg.Connectors.LDAP.BindPasswordBytes)
	iamCfg.Connectors.LDAP.BindPasswordBytes = nil
	if s.resolvedIAMCfg != nil {
		s.resolvedIAMCfg.Connectors.LDAP.BindPassword = ""
		secsecrets.ZeroBuffer(s.resolvedIAMCfg.Connectors.LDAP.BindPasswordBytes)
		s.resolvedIAMCfg.Connectors.LDAP.BindPasswordBytes = nil
	}
	if err != nil {
		return nil, ExitAuthError, fmt.Errorf("initializing IAM auth middleware: %w", err)
	}
	authMW.WithClientIPResolver(getClientIP)
	authMW.WithCookieSecurity(s.cfg.EnableTLS, isTrustedProxyRequest)
	if s.api != nil {
		s.api.SetAdminUserDirectory(localAuth)
		mergedNotif := mergeNotificationsConfig(iamCfg.Notifications, s.cfg)
		authMW.RBAC().SetAllowUnauthenticatedNotify(mergedNotif.SMTP.AllowUnauthenticated)
		if notifyErr := s.api.ConfigureNotificationsWithAuth(mergedNotif, iamCfg.Enabled); notifyErr != nil {
			_ = authMW.Close()
			return nil, ExitConfigError, fmt.Errorf("configuring IAM notifications: %w", notifyErr)
		}
	}
	s.configureAPIAuth(authMW, iamCfg)
	ensureLogger(s.logger).Info("IAM Authentication middleware enabled",
		"iam_config", s.cfg.IAMConfigFile,
		"connector", iamCfg.Connector,
		"active_connectors", authMW.ActiveConnectors(),
	)
	return authMW.Handler(next), ExitSuccess, nil
}

func resolveLocalAuthenticator(iamCfg auth.IAMConfig, _ *slog.Logger) (*auth.LocalAuthenticator, error) {
	if !iamCfg.Enabled {
		if strings.TrimSpace(iamCfg.UsersFilePath) == "" {
			return nil, nil //nolint:nilnil // Disabled IAM does not require a users directory
		}
	} else if strings.TrimSpace(iamCfg.UsersFilePath) == "" {
		return nil, errors.New("IAM authentication requires iam.usersFilePath for mandatory user pre-enrollment")
	}
	localAuth, err := auth.NewLocalAuthenticator(iamCfg.UsersFilePath)
	if err != nil {
		return nil, fmt.Errorf("loading users directory '%s': %w", iamCfg.UsersFilePath, err)
	}
	return localAuth, nil
}

func mergeNotificationsConfig(base auth.NotificationsConfig, sc serverConfig) auth.NotificationsConfig {
	mergeSMTPStringFields(&base.SMTP, sc)
	mergeSMTPBoolFields(&base.SMTP, sc)
	if sc.SMTPPort > 0 && (base.SMTP.Port == 0 || sc.SMTPPort != defaultSMTPFlagPort || os.Getenv("SMTP_PORT") != "") {
		base.SMTP.Port = sc.SMTPPort
	}
	if d := strings.TrimSpace(sc.SMTPAllowedDomains); d != "" {
		var parsed []string
		for part := range strings.SplitSeq(d, ",") {
			if clean := strings.TrimSpace(part); clean != "" {
				parsed = append(parsed, clean)
			}
		}
		base.SMTP.AllowedRecipientDomains = parsed
	}
	return base
}

func mergeSMTPStringFields(dst *auth.SMTPConfig, sc serverConfig) {
	if h := strings.TrimSpace(sc.SMTPHost); h != "" {
		dst.Host = h
	}
	if u := strings.TrimSpace(sc.SMTPUsername); u != "" {
		dst.Username = u
	}
	if sc.SMTPPassword != "" {
		dst.Password = sc.SMTPPassword
	}
	if f := strings.TrimSpace(sc.SMTPFrom); f != "" {
		dst.From = f
	}
	if b := strings.TrimSpace(sc.SMTPBaseURL); b != "" {
		dst.ExternalBaseURL = b
	}
}

func mergeSMTPBoolFields(dst *auth.SMTPConfig, sc serverConfig) {
	dst.Enabled = dst.Enabled || sc.SMTPEnabled
	dst.AllowUnauthenticated = dst.AllowUnauthenticated || sc.SMTPAllowUnauth
	dst.AllowOpenRecipients = dst.AllowOpenRecipients || sc.SMTPAllowOpenRcpts
	dst.RequireTLS = dst.RequireTLS || sc.SMTPRequireTLS
	dst.ImplicitTLS = dst.ImplicitTLS || sc.SMTPImplicitTLS
	dst.AllowInsecureTLS = dst.AllowInsecureTLS || sc.SMTPInsecureTLS
}
