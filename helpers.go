package main

import (
	"compress/gzip"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/edsilegxrepo/ots/pkg/metrics"
	"github.com/edsilegxrepo/ots/pkg/storage"
)

const (
	CSPSrcSelf       = "'self'"
	CSPSrcNone       = "'none'"
	CSPSrcSchemeData = "data:"
)

type (
	// fsStack provides a layered fs.ReadFileFS implementation over multiple fs.FS instances.
	fsStack []fs.FS

	gzipResponseWriter struct {
		http.ResponseWriter
		gz          *gzip.Writer
		wroteHeader bool
		compressed  bool
	}

	statusResponseWriter struct {
		http.ResponseWriter
		statusCode int
	}

	// CSP helps build Content-Security-Policy header strings.
	CSP map[string][]string
)

var gzipWriterPool = sync.Pool{
	New: func() any {
		return gzip.NewWriter(io.Discard)
	},
}

func (f fsStack) Open(name string) (fs.File, error) {
	for _, fsys := range f {
		if file, err := fsys.Open(name); err == nil {
			return file, nil
		}
	}
	return nil, fs.ErrNotExist
}

func (f fsStack) ReadFile(name string) ([]byte, error) {
	for _, fsys := range f {
		if rfs, ok := fsys.(fs.ReadFileFS); ok {
			if data, err := rfs.ReadFile(name); err == nil {
				return data, nil
			}
		} else if file, err := fsys.Open(name); err == nil {
			data, err := io.ReadAll(file)
			_ = file.Close()
			if err == nil {
				return data, nil
			}
		}
	}
	return nil, fs.ErrNotExist
}

func (w *gzipResponseWriter) Flush() {
	if w.compressed {
		_ = w.gz.Flush()
	}
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *gzipResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *gzipResponseWriter) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.compressed {
		n, err := w.gz.Write(b)
		if err != nil {
			return n, fmt.Errorf("gzip write: %w", err)
		}
		return n, nil
	}
	n, err := w.ResponseWriter.Write(b)
	if err != nil {
		return n, fmt.Errorf("response write: %w", err)
	}
	return n, nil
}

func (w *gzipResponseWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true

	// Skip gzip encoding for 204 No Content, 304 Not Modified, or 1xx statuses
	if code == http.StatusNoContent || code == http.StatusNotModified || (code >= http.StatusContinue && code < http.StatusOK) {
		w.Header().Del("Content-Encoding")
		w.ResponseWriter.WriteHeader(code)
		return
	}

	w.compressed = true
	w.Header().Set("Content-Encoding", "gzip")
	w.ResponseWriter.WriteHeader(code)
}

func (rw *statusResponseWriter) WriteHeader(code int) {
	rw.statusCode = code
	rw.ResponseWriter.WriteHeader(code)
}

func (c CSP) Add(directive, src string) {
	c[directive] = append(c[directive], src)
}

func (c CSP) String() string {
	parts := make([]string, 0, len(c))
	for _, k := range slices.Sorted(maps.Keys(c)) {
		parts = append(parts, fmt.Sprintf("%s %s", k, strings.Join(c[k], " ")))
	}
	return strings.Join(parts, "; ")
}

func (c CSP) ToHeaderValue() string {
	return c.String()
}

func ensureLogger(logger *slog.Logger) *slog.Logger {
	if logger == nil {
		return slog.New(slog.DiscardHandler)
	}
	return logger
}

func parseCIDRs(subnets []string, logger *slog.Logger) []*net.IPNet {
	if len(subnets) == 0 {
		return nil
	}
	log := ensureLogger(logger)
	nets := make([]*net.IPNet, 0, len(subnets))
	for _, sn := range subnets {
		_, netw, err := net.ParseCIDR(strings.TrimSpace(sn))
		if err != nil {
			log.Warn("invalid subnet specified", "subnet", sn, "error", err)
			continue
		}
		nets = append(nets, netw)
	}
	return nets
}

func requestInParsedSubnets(r *http.Request, nets []*net.IPNet, logger *slog.Logger) bool {
	if len(nets) == 0 {
		return false
	}

	log := ensureLogger(logger)
	remote, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		log.Error("parsing remote address", "error", err)
		return false
	}

	remoteIP := net.ParseIP(remote)
	if remoteIP == nil {
		log.Error("parsing remote IP address")
		return false
	}

	for _, netw := range nets {
		if netw.Contains(remoteIP) {
			return true
		}
	}

	return false
}

func requestInSubnetList(r *http.Request, subnets []string) bool {
	return requestInParsedSubnets(r, parseCIDRs(subnets, nil), nil)
}

func updateStoredSecretsCount(store storage.Storage, collector *metrics.Collector, logger *slog.Logger) {
	n, err := store.Count()
	if err != nil {
		ensureLogger(logger).Error("counting stored secrets", "error", err)
		return
	}
	collector.UpdateSecretsCount(n)
}

func isPrecompressedAsset(urlPath string) bool {
	switch strings.ToLower(path.Ext(urlPath)) {
	case ".woff2", ".woff", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".gz", ".zip", ".br":
		return true
	default:
		return false
	}
}

func acceptsGzip(acceptEncoding string) bool {
	for token := range strings.SplitSeq(acceptEncoding, ",") {
		coding, params, hasParams := strings.Cut(token, ";")
		coding = strings.TrimSpace(coding)
		if !strings.EqualFold(coding, "gzip") {
			continue
		}
		if !hasParams {
			return true
		}
		rejected := false
		for param := range strings.SplitSeq(params, ";") {
			k, v, ok := strings.Cut(param, "=")
			if !ok || !strings.EqualFold(strings.TrimSpace(k), "q") {
				continue
			}
			val := strings.TrimSpace(v)
			if val == "0" || val == "0.0" || val == "0.00" || val == "0.000" {
				rejected = true
				break
			}
		}
		if !rejected {
			return true
		}
	}
	return false
}

func gzipMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isPrecompressedAsset(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Add("Vary", "Accept-Encoding")
		if !acceptsGzip(r.Header.Get("Accept-Encoding")) {
			next.ServeHTTP(w, r)
			return
		}

		gz := gzipWriterPool.Get().(*gzip.Writer)
		gz.Reset(w)
		gzw := &gzipResponseWriter{
			ResponseWriter: w,
			gz:             gz,
		}
		defer func() {
			if gzw.compressed {
				_ = gz.Close()
			}
			gz.Reset(io.Discard)
			gzipWriterPool.Put(gz)
		}()

		next.ServeHTTP(gzw, r)
	})
}

func httpLoggerMiddleware(next http.Handler, logger *slog.Logger) http.Handler {
	log := ensureLogger(logger)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rw := &statusResponseWriter{ResponseWriter: w, statusCode: http.StatusOK}
		next.ServeHTTP(rw, r)
		log.Info("HTTP Request",
			"method", r.Method,
			"path", r.URL.Path,
			"remote", r.RemoteAddr,
			"status", rw.statusCode,
			"duration", time.Since(start).String(),
			"user_agent", r.UserAgent(),
		)
	})
}

func CSPSrcNonce(nonce string) string {
	return fmt.Sprintf("'nonce-%s'", nonce)
}
