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
	"mime"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gorilla/mux"
	"github.com/sirupsen/logrus"

	"github.com/edsilegxrepo/ots/pkg/auth"
	"github.com/edsilegxrepo/ots/pkg/customization"
	"github.com/edsilegxrepo/ots/pkg/metrics"
)

const (
	scriptNonceSize        = 32
	defaultLogFileMode     = 0o644
	defaultSecretExpirySec = 86400
	serverHeaderTimeout    = 5 * time.Second
	serverIOTimeout        = 2 * time.Minute
	serverIdleTimeout      = 120 * time.Second
	serverShutdownGrace    = 10 * time.Second
	maxHTTPHeaderBytes     = 1 << 20 // 1 MiB
	ExitSuccess            = 0
	ExitConfigError        = 2
	ExitNetworkError       = 3
	ExitStorageError       = 4
	ExitAuthError          = 5
	ExitFileIOError        = 6
)

type serverConfig struct {
	Customize      string `flag:"customize" default:"" description:"Customize-File to load"`
	Listen         string `flag:"listen" default:":3000" description:"IP/Port to listen on"`
	LogRequests    bool   `flag:"log-requests" default:"true" description:"Enable request logging"`
	LogLevel       string `flag:"log-level" default:"info" description:"Set log level (debug, info, warning, error)"`
	LogFilePath    string `flag:"log-file-path" default:"" description:"Path to file for appending log output (e.g. /var/log/ots.log)"`
	LogFormat      string `flag:"log-format" default:"text" description:"Set log output format (text, json, ndjson)"`
	SecretExpiry   int64  `flag:"secret-expiry" default:"86400" description:"Maximum expiry of the stored secrets in seconds"`
	StorageType    string `flag:"storage-type" default:"mem" description:"Storage to use for putting secrets to"`
	VersionAndExit bool   `flag:"version" default:"false" description:"Print version information and exit"`
	EnableTLS      bool   `flag:"enable-tls" default:"false" description:"Enable HTTPS/TLS"`
	CertFile       string `flag:"cert-file" default:"" description:"Path to the TLS certificate file"`
	KeyFile        string `flag:"key-file" default:"" description:"Path to the TLS private key file"`
	IAMConfigFile  string `flag:"iam-config" default:"" description:"Path to iam.yaml configuration file"`
}

// Server encapsulates runtime HTTP dependencies without relying on implicit package state inside handlers.
type Server struct {
	cfg         serverConfig
	cust        customization.Customize
	assets      fsStack
	indexTpl    *template.Template
	api         *APIServer
	metricsNets []*net.IPNet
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

//nolint:revive // enableTLS parameter is a deliberate configuration control flag for socket hardening
func hardenListener(listen string, enableTLS bool) string {
	if !enableTLS {
		if listen != ":3000" {
			// User explicitly specified custom --listen (e.g. for Docker, K8s, or external reverse proxy)
			host, _, err := net.SplitHostPort(listen)
			if err == nil && (host == "" || host == "0.0.0.0" || host == "::") {
				logrus.WithField("listen", listen).Warn("TLS is disabled while listening on a wildcard interface. Ensure an upstream reverse proxy terminates HTTPS.")
			}
			return listen
		}
		// Unset/default listener: harden to loopback 127.0.0.1:3000 by default
		logrus.WithField("listen", "127.0.0.1:3000").Info("TLS not enabled: hardening default HTTP listener to loopback 127.0.0.1:3000")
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
	flagSet.Int64Var(&cfg.SecretExpiry, "secret-expiry", getEnvOrDefaultInt64("SECRET_EXPIRY", defaultSecretExpirySec), "Maximum expiry in seconds")
	flagSet.StringVar(&cfg.StorageType, "storage-type", getEnvOrDefault("STORAGE_TYPE", "mem"), "Storage engine type")
	flagSet.BoolVar(&cfg.VersionAndExit, "version", false, "Print version information and exit")
	flagSet.BoolVar(&cfg.EnableTLS, "enable-tls", getEnvOrDefaultBool("ENABLE_TLS", false), "Enable HTTPS/TLS")
	flagSet.StringVar(&cfg.CertFile, "cert-file", getEnvOrDefault("CERT_FILE", ""), "Path to TLS cert")
	flagSet.StringVar(&cfg.KeyFile, "key-file", getEnvOrDefault("KEY_FILE", ""), "Path to TLS key")
	flagSet.StringVar(&cfg.IAMConfigFile, "iam-config", getEnvOrDefault("IAM_CONFIG", ""), "Path to IAM config file")

	if !flag.Parsed() {
		if err := flagSet.Parse(os.Args[1:]); err != nil {
			return fmt.Errorf("parsing flags: %w", err)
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

func initApp() (*os.File, error) {
	if err := parseFlags(); err != nil {
		return nil, err
	}

	l, err := logrus.ParseLevel(cfg.LogLevel)
	if err != nil {
		return nil, fmt.Errorf("parsing log-level: %w", err)
	}
	logrus.SetLevel(l)

	switch strings.ToLower(cfg.LogFormat) {
	case "json", "ndjson":
		logrus.SetFormatter(&logrus.JSONFormatter{
			TimestampFormat: time.RFC3339,
		})
	default:
		logrus.SetFormatter(&logrus.TextFormatter{
			FullTimestamp: true,
		})
	}

	var logFile *os.File
	if cfg.LogFilePath != "" {
		// #nosec G302 -- Log file permissions 0644 are standard for server logging
		logFile, err = os.OpenFile(cfg.LogFilePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, defaultLogFileMode)
		if err != nil {
			return nil, fmt.Errorf("%w: opening log-file-path %q: %w", errFileIO, cfg.LogFilePath, err)
		}
		logrus.SetOutput(logFile)
	}

	// Register .woff2 explicitly so FROM scratch containers serve web fonts cleanly under nosniff
	_ = mime.AddExtensionType(".woff2", "font/woff2")

	if cust, err = customization.Load(cfg.Customize); err != nil {
		if logFile != nil {
			logrus.SetOutput(os.Stderr)
			_ = logFile.Close()
		}
		return nil, fmt.Errorf("loading customizations: %w", err)
	}

	frontendFS, err := fs.Sub(embeddedAssets, "frontend")
	if err != nil {
		if logFile != nil {
			logrus.SetOutput(os.Stderr)
			_ = logFile.Close()
		}
		return nil, fmt.Errorf("creating sub-fs for assets: %w", err)
	}
	assets = append(assets, frontendFS)

	if cust.OverlayFSPath != "" {
		overlayRoot, err := os.OpenRoot(cust.OverlayFSPath)
		if err != nil {
			if logFile != nil {
				logrus.SetOutput(os.Stderr)
				_ = logFile.Close()
			}
			return nil, fmt.Errorf("%w: opening overlay-fs path %q: %w", errFileIO, cust.OverlayFSPath, err)
		}
		overlayRootHandle = overlayRoot
		assets = append(fsStack{overlayRoot.FS()}, assets...)
	}

	cfg.Listen = hardenListener(cfg.Listen, cfg.EnableTLS)

	return logFile, nil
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
	logFile, err := initApp()
	if err != nil {
		logrus.WithError(err).Error("initializing app")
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
		logrus.WithField("version", version).Info("ots")
		return ExitSuccess
	}

	if cfg.EnableTLS && (cfg.CertFile == "" || cfg.KeyFile == "") {
		logrus.Error("TLS is enabled but cert-file or key-file is not provided")
		return ExitConfigError
	}

	indexTpl, err = loadIndexTemplate()
	if err != nil {
		logrus.WithError(err).Error("loading index.html Go template")
		return ExitConfigError
	}

	return startAndServe()
}

func closeLogFile(logFile *os.File) {
	logrus.SetOutput(os.Stderr)
	if closeErr := logFile.Close(); closeErr != nil {
		logrus.WithError(closeErr).Error("closing log file")
	}
}

func startAndServe() int {
	collector := metrics.New()

	store, err := getStorageByType(cfg.StorageType)
	if err != nil {
		logrus.WithError(err).Error("initializing storage")
		return ExitStorageError
	}
	defer func() {
		if cl, ok := store.(io.Closer); ok {
			if closeErr := cl.Close(); closeErr != nil {
				logrus.WithError(closeErr).Error("closing storage backend")
			}
		}
	}()

	api := NewAPI(store, collector)
	defer func() { _ = api.Close() }()

	hdl, exitCode, err := setupHTTPHandler(api)
	if err != nil {
		logrus.WithError(err).Error("configuring HTTP handler and IAM auth")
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
	bgWG.Go(func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-rootCtx.Done():
				return
			case <-ticker.C:
				updateStoredSecretsCount(store, collector)
				api.reconcileStorageBytes()
			}
		}
	})
	defer func() {
		stopSignals()
		bgWG.Wait()
	}()

	return serveAndShutdown(rootCtx, server, stopSignals)
}

func serveAndShutdown(rootCtx context.Context, server *http.Server, stopSignals context.CancelFunc) int {
	serveErrCh := make(chan error, 1)
	go func() {
		logrus.WithFields(logrus.Fields{
			"secret_expiry": time.Duration(cfg.SecretExpiry) * time.Second,
			"version":       version,
		}).Info("ots started")

		var serveErr error
		if cfg.EnableTLS {
			logrus.Infof("Starting HTTPS server on %s", cfg.Listen)
			serveErr = server.ListenAndServeTLS(cfg.CertFile, cfg.KeyFile)
		} else {
			logrus.Infof("Starting HTTP server on %s", cfg.Listen)
			serveErr = server.ListenAndServe()
		}

		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			serveErrCh <- serveErr
		}
	}()

	select {
	case serveErr := <-serveErrCh:
		logrus.WithError(serveErr).Error("HTTP server quit unexpectedly")
		stopSignals()
		return ExitNetworkError
	case <-rootCtx.Done():
		logrus.Info("Shutting down server gracefully...")
	}

	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(rootCtx), serverShutdownGrace)
	defer cancel()

	if shutdownErr := server.Shutdown(shutdownCtx); shutdownErr != nil {
		logrus.WithError(shutdownErr).Error("Server forced to shutdown")
		return ExitNetworkError
	}

	logrus.Info("Server stopped cleanly")
	return ExitSuccess
}

func main() {
	os.Exit(run())
}

func newDefaultServer(api *APIServer) *Server {
	return &Server{
		cfg:         cfg,
		cust:        cust,
		assets:      assets,
		indexTpl:    indexTpl,
		api:         api,
		metricsNets: parseCIDRs(cust.MetricsAllowedSubnets),
	}
}

func setupHTTPHandler(api *APIServer) (http.Handler, int, error) {
	return newDefaultServer(api).handler()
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
		logrus.WithError(err).Error("writing asset data")
	}
}

func (s *Server) handleIndex(w http.ResponseWriter, _ *http.Request) {
	inlineContentNonce := make([]byte, scriptNonceSize)
	if _, err := rand.Read(inlineContentNonce); err != nil {
		logrus.WithError(err).Error("generating script nonce")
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
	w.Header().Set("X-XSS-Protection", "1; mode=block")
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
		logrus.WithError(err).Error("executing index template")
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
	r := mux.NewRouter()

	if s.api != nil {
		s.api.Register(r.PathPrefix("/api").Subrouter())

		metricsHandler := handleRemoveAcceptEncoding(s.api.collector.Handler())
		r.HandleFunc("/metrics", func(w http.ResponseWriter, req *http.Request) {
			if !requestInParsedSubnets(req, s.metricsNets) {
				http.Error(w, "403 forbidden", http.StatusForbidden)
				return
			}
			metricsHandler.ServeHTTP(w, req)
		}).Methods(http.MethodGet)
	}

	r.HandleFunc("/robots.txt", s.handleRobots).
		Methods(http.MethodGet)
	r.HandleFunc("/", s.handleIndex).
		Methods(http.MethodGet)
	r.PathPrefix("/").HandlerFunc(s.assetDelivery).
		Methods(http.MethodGet)

	hdl := http.NewCrossOriginProtection().Handler(r)

	if s.cfg.IAMConfigFile != "" {
		iamData, err := os.ReadFile(s.cfg.IAMConfigFile)
		if err != nil {
			return nil, ExitConfigError, fmt.Errorf("reading iam-config file '%s': %w", s.cfg.IAMConfigFile, err)
		}
		iamCfg, err := auth.LoadIAMConfig(iamData)
		if err != nil {
			return nil, ExitConfigError, fmt.Errorf("parsing iam-config YAML '%s': %w", s.cfg.IAMConfigFile, err)
		}
		var localAuth *auth.LocalAuthenticator
		if iamCfg.Connector == "local" || iamCfg.UsersFilePath != "" {
			localAuth, err = auth.NewLocalAuthenticator(iamCfg.UsersFilePath)
			if err != nil && iamCfg.Connector == "local" {
				return nil, ExitAuthError, fmt.Errorf("loading local users file '%s': %w", iamCfg.UsersFilePath, err)
			}
			if err != nil {
				logrus.WithError(err).Warnf("failed to load local users file '%s'", iamCfg.UsersFilePath)
			}
		}
		authMW, err := auth.NewAuthMiddleware(iamCfg, localAuth)
		if err != nil {
			return nil, ExitAuthError, fmt.Errorf("initializing IAM auth middleware: %w", err)
		}
		hdl = authMW.Handler(hdl)
		logrus.WithFields(logrus.Fields{
			"iam_config": s.cfg.IAMConfigFile,
			"connector":  iamCfg.Connector,
		}).Info("IAM Authentication middleware enabled")
	}

	hdl = s.securityHeadersMiddleware(hdl)
	hdl = gzipMiddleware(hdl)
	if s.cfg.LogRequests {
		hdl = httpLoggerMiddleware(hdl)
	}

	return hdl, ExitSuccess, nil
}

func (s *Server) securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer-when-downgrade")
		if s.cfg.EnableTLS {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}
