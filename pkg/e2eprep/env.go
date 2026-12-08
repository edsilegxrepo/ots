package e2eprep

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	// EnvManifestPath points container_e2e tests to the generated Manifest JSON file.
	EnvManifestPath = "OTS_E2E_MANIFEST"
	// EnvEndpointsPath points container_e2e tests to the resolved Endpoints JSON file.
	EnvEndpointsPath = "OTS_E2E_ENDPOINTS"
	// EnvSSLCAFile overrides Go x509 system trust in container_e2e runs via SSL_CERT_FILE.
	EnvSSLCAFile = "SSL_CERT_FILE"
)

// FormatExports renders POSIX shell export statements for run_container_e2e.sh eval.
func FormatExports(manifestPath, endpointsPath, caFile string, ep *Endpoints) string {
	lines := []string{
		fmt.Sprintf("export %s=%q", EnvManifestPath, manifestPath),
		fmt.Sprintf("export %s=%q", EnvEndpointsPath, endpointsPath),
		fmt.Sprintf("export %s=%q", EnvSSLCAFile, caFile),
		fmt.Sprintf("export OTS_E2E_REDIS_STANDALONE=%q", ep.RedisStandaloneAddr),
		fmt.Sprintf("export OTS_E2E_REDIS_SENTINEL=%q", ep.RedisSentinelAddr),
		fmt.Sprintf("export OTS_E2E_REDIS_CLUSTER=%q", strings.Join(ep.RedisClusterAddrs, ",")),
		fmt.Sprintf("export OTS_E2E_MEMCACHED=%q", strings.Join(ep.MemcachedAddrs, ",")),
		fmt.Sprintf("export OTS_E2E_LDAP1_LDAPS=%q", ep.LDAPPrimaryLDAPS),
		fmt.Sprintf("export OTS_E2E_LDAP1_STARTTLS=%q", ep.LDAPPrimaryStartTLS),
		fmt.Sprintf("export OTS_E2E_LDAP2_LDAPS=%q", ep.LDAPSecondLDAPS),
		fmt.Sprintf("export OTS_E2E_LDAP2_STARTTLS=%q", ep.LDAPSecondStartTLS),
		fmt.Sprintf("export OTS_E2E_AUTHELIA_URL=%q", ep.AutheliaURL),
		fmt.Sprintf("export OTS_E2E_MAILPIT_SMTP=%q", ep.MailpitSMTPAddr),
		fmt.Sprintf("export OTS_E2E_MAILPIT_HTTP=%q", ep.MailpitHTTPURL),
	}
	return strings.Join(lines, "\n") + "\n"
}

// LoadManifest reads a generated Manifest JSON file from disk.
func LoadManifest(path string) (*Manifest, error) {
	raw, err := os.ReadFile(filepath.Clean(path)) //#nosec G304 G703 -- Path comes from OTS_E2E_MANIFEST test runner variable
	if err != nil {
		return nil, fmt.Errorf("reading manifest %s: %w", path, err)
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("decoding manifest %s: %w", path, err)
	}
	return &m, nil
}

// LoadEndpoints reads a generated Endpoints JSON file from disk.
func LoadEndpoints(path string) (*Endpoints, error) {
	raw, err := os.ReadFile(filepath.Clean(path)) //#nosec G304 G703 -- Path comes from OTS_E2E_ENDPOINTS test runner variable
	if err != nil {
		return nil, fmt.Errorf("reading endpoints %s: %w", path, err)
	}
	var ep Endpoints
	if err := json.Unmarshal(raw, &ep); err != nil {
		return nil, fmt.Errorf("decoding endpoints %s: %w", path, err)
	}
	return &ep, nil
}

// RequireContainerE2EEnv fails fast with clear harness instructions when container_e2e env vars are absent.
func RequireContainerE2EEnv(tb testing.TB) (*Manifest, *Endpoints) {
	tb.Helper()
	mPath := strings.TrimSpace(os.Getenv(EnvManifestPath))
	ePath := strings.TrimSpace(os.Getenv(EnvEndpointsPath))
	if mPath == "" || ePath == "" {
		tb.Fatalf("missing %s / %s: run ./tools/run_container_e2e.sh (or wsl --cd <repo> ./tools/run_container_e2e.sh) to provision ephemeral containers first", EnvManifestPath, EnvEndpointsPath)
	}
	m, err := LoadManifest(mPath)
	if err != nil {
		tb.Fatalf("loading container_e2e manifest: %v", err)
	}
	ep, err := LoadEndpoints(ePath)
	if err != nil {
		tb.Fatalf("loading container_e2e endpoints: %v", err)
	}
	return m, ep
}
