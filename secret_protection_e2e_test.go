//go:build e2e

package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/edsilegxrepo/ots/pkg/auth"
)

type webhookAuditCapture struct {
	srv       *httptest.Server
	mu        sync.Mutex
	events    map[string]string
	sigErrors []string
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, err := s.buf.Write(p)
	if err != nil {
		return n, fmt.Errorf("writing sync buffer: %w", err)
	}
	return n, nil
}

func runSecretProtectorCLI(t *testing.T, spBin string, stdin string, args ...string) string {
	t.Helper()
	// #nosec G204 -- Test invokes freshly compiled cmd/secretprotector binary in t.TempDir()
	cmd := exec.CommandContext(t.Context(), spBin, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	require.NoErrorf(t, err, "secretprotector %v failed: stderr=%s", args, stderr.String())
	return strings.TrimSpace(stdout.String())
}

func waitForHTTPOK(t *testing.T, url string, proc *exec.Cmd, stderr *syncBuffer) {
	t.Helper()
	client := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
		require.NoError(t, err)
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		if proc.ProcessState != nil && proc.ProcessState.Exited() {
			t.Fatalf("ots exited early before readiness: stderr=%s", stderr.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s; stderr=%s", url, stderr.String())
}

func buildSecretProtectorTestBinaries(t *testing.T) (spBin, otsBin string) {
	t.Helper()
	binDir := t.TempDir()
	exeSuffix := ""
	if runtime.GOOS == "windows" {
		exeSuffix = ".exe"
	}

	spBin = filepath.Join(binDir, "secretprotector"+exeSuffix)
	otsBin = filepath.Join(binDir, "ots"+exeSuffix)

	// #nosec G204 -- Test compiles cmd/secretprotector and ots binaries into isolated t.TempDir()
	buildSP := exec.CommandContext(t.Context(), "go", "build", "-o", spBin, "github.com/edsilegxrepo/secretprotector/cmd/secretprotector")
	outSP, err := buildSP.CombinedOutput()
	require.NoErrorf(t, err, "building secretprotector failed: %s", string(outSP))

	// #nosec G204 -- Test compiles ots binary into isolated t.TempDir()
	buildOTS := exec.CommandContext(t.Context(), "go", "build", "-o", otsBin, ".")
	outOTS, err := buildOTS.CombinedOutput()
	require.NoErrorf(t, err, "building ots failed: %s", string(outOTS))
	return spBin, otsBin
}

func startWebhookAuditCapture(t *testing.T, webhookSecret string) *webhookAuditCapture {
	t.Helper()
	capture := &webhookAuditCapture{events: make(map[string]string)}
	capture.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, readErr := io.ReadAll(r.Body)
		if readErr != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var ev struct {
			EventType string `json:"event_type"`
		}
		_ = json.Unmarshal(body, &ev)

		mac := hmac.New(sha256.New, []byte(webhookSecret))
		_, _ = mac.Write(body)
		expectedSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))

		capture.mu.Lock()
		if gotSig := r.Header.Get("X-Ots-Signature-256"); gotSig != expectedSig {
			capture.sigErrors = append(capture.sigErrors, fmt.Sprintf("event %s sig mismatch: got %q want %q", ev.EventType, gotSig, expectedSig))
		}
		capture.events[ev.EventType] = r.Header.Get("X-Ots-Signature-256")
		capture.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(capture.srv.Close)
	return capture
}

func writeSecretProtectorE2EIAMConfig(t *testing.T, ctReceipt, ctWebhook, webhookURL string) string {
	t.Helper()
	workDir := t.TempDir()
	userHash, err := auth.HashPassword("LocalPass123!")
	require.NoError(t, err)
	usersPath := filepath.Join(workDir, "users.yaml")
	require.NoError(t, os.WriteFile(usersPath, []byte(fmt.Sprintf(`users:
  - username: "alice"
    provider: "local"
    hash: %q
    groups: ["OTS-Creators"]
    disabled: false
`, userHash)), 0o600))

	iamPath := filepath.Join(workDir, "iam.yaml")
	require.NoError(t, os.WriteFile(iamPath, []byte(fmt.Sprintf(`iam:
  enabled: true
  connector: "local"
  requireEncryptedSecrets: true
  usersFilePath: %q
  protectedEndpoints: ["/api/create", "/api/create/raw"]
  policy:
    defaultPolicy: "deny"
    allowedGroups: ["OTS-Creators"]
  connectors:
    local:
      enabled: true
  notifications:
    readReceipts:
      enabled: true
      signingSecret: %q
    webhooks:
      - name: "e2e-audit"
        url: %q
        allowInsecureHTTP: true
        secret: %q
        events: ["secret_created", "secret_accessed"]
`, usersPath, ctReceipt, webhookURL, ctWebhook)), 0o600))
	return iamPath
}

func exerciseEncryptedSecretRoundTrip(t *testing.T, baseURL string) {
	t.Helper()
	client := &http.Client{Timeout: 5 * time.Second}

	createReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, baseURL+"/api/create", strings.NewReader(`{"secret":"zero-plaintext-e2e","receipt":true}`))
	require.NoError(t, err)
	createReq.Header.Set("Content-Type", "application/json")
	createReq.Header.Set("X-Requested-With", "XMLHttpRequest")
	createReq.SetBasicAuth("alice", "LocalPass123!")

	createResp, err := client.Do(createReq)
	require.NoError(t, err)
	defer func() { _ = createResp.Body.Close() }()
	require.Equal(t, http.StatusCreated, createResp.StatusCode)

	var created struct {
		SecretID     string `json:"secret_id"`
		ReceiptToken string `json:"receipt_token"`
	}
	require.NoError(t, json.NewDecoder(createResp.Body).Decode(&created))
	assert.NotEmpty(t, created.SecretID)
	assert.NotEmpty(t, created.ReceiptToken)

	getReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+"/api/get/"+created.SecretID, nil)
	require.NoError(t, err)
	getResp, err := client.Do(getReq)
	require.NoError(t, err)
	defer func() { _ = getResp.Body.Close() }()
	require.Equal(t, http.StatusOK, getResp.StatusCode)

	rcptReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+"/api/receipt/status?token="+created.ReceiptToken, nil)
	require.NoError(t, err)
	rcptResp, err := client.Do(rcptReq)
	require.NoError(t, err)
	defer func() { _ = rcptResp.Body.Close() }()
	require.Equal(t, http.StatusOK, rcptResp.StatusCode)
}

func TestSecretProtectorCLIInteropE2E(t *testing.T) {
	spBin, otsBin := buildSecretProtectorTestBinaries(t)

	// Generate key via cmd/secretprotector -generate-raw and store cleanly outside %TEMP% on Windows.
	rawKey := runSecretProtectorCLI(t, spBin, "", "-generate-raw")
	require.Len(t, rawKey, 32)

	keyDir, err := os.MkdirTemp(".", "ots-e2e-spkey-*") //nolint:usetesting // Must stay outside OS %TEMP% on Windows
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(keyDir) })

	keyFile := filepath.Join(keyDir, "master.key")
	require.NoError(t, os.WriteFile(keyFile, []byte(rawKey+"\n"), 0o600))

	const (
		redisPlain   = "redis-cli-interop-pass!"
		webhookPlain = "whsec-cli-interop-hmac!"
		receiptPlain = "rcpt-cli-interop-hmac!"
	)
	ctRedis := runSecretProtectorCLI(t, spBin, redisPlain+"\n", "-key-file", keyFile, "-encrypt", "-")
	ctWebhook := runSecretProtectorCLI(t, spBin, webhookPlain+"\n", "-key-file", keyFile, "-encrypt", "-")
	ctReceipt := runSecretProtectorCLI(t, spBin, receiptPlain+"\n", "-key-file", keyFile, "-encrypt", "-")

	mr := miniredis.RunT(t)
	mr.RequireAuth(redisPlain)
	wh := startWebhookAuditCapture(t, webhookPlain)
	iamPath := writeSecretProtectorE2EIAMConfig(t, ctReceipt, ctWebhook, wh.srv.URL)

	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	listenAddr := ln.Addr().String()
	require.NoError(t, ln.Close())

	// #nosec G204 -- Test launches freshly compiled ots binary in isolated t.TempDir()
	cmd := exec.CommandContext(t.Context(), otsBin,
		"--listen", listenAddr, "--storage-type", "redis://"+mr.Addr()+"/0",
		"--iam-config", iamPath, "--master-key-file", keyFile, "--require-encrypted-secrets",
	)
	cmd.Env = append(os.Environ(), "REDIS_PASSWORD="+ctRedis, "SECRETPROTECTOR_MASTER_KEY=", "SECRETPROTECTOR_KEY_FILE=")
	var otsOut, otsErr syncBuffer
	cmd.Stdout, cmd.Stderr = &otsOut, &otsErr
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
	})

	baseURL := "http://" + listenAddr
	waitForHTTPOK(t, baseURL+"/api/healthz", cmd, &otsErr)
	exerciseEncryptedSecretRoundTrip(t, baseURL)

	require.Eventually(t, func() bool {
		wh.mu.Lock()
		defer wh.mu.Unlock()
		return wh.events["secret_created"] != "" && wh.events["secret_accessed"] != ""
	}, 5*time.Second, 25*time.Millisecond)

	wh.mu.Lock()
	assert.Empty(t, wh.sigErrors)
	wh.mu.Unlock()

	combinedLogs := otsOut.String() + otsErr.String()
	for _, secretVal := range []string{redisPlain, webhookPlain, receiptPlain, rawKey} {
		assert.NotContains(t, combinedLogs, secretVal)
	}

	// #nosec G204 -- Negative check launching freshly compiled ots binary
	failCmd := exec.CommandContext(t.Context(), otsBin,
		"--listen", listenAddr, "--storage-type", "mem",
		"--smtp-enabled", "--smtp-host", "127.0.0.1",
		"--smtp-password", "leaked-plaintext-sentinel", "--require-encrypted-secrets",
	)
	failOut, failErr := failCmd.CombinedOutput()
	require.Error(t, failErr)
	var exitErr *exec.ExitError
	require.ErrorAs(t, failErr, &exitErr)
	assert.Equal(t, ExitAuthError, exitErr.ExitCode())
	assert.NotContains(t, string(failOut), "leaked-plaintext-sentinel")

	verifyEnvKeySourcesAndHelpHygiene(t, otsBin, mr, ctRedis, rawKey, keyFile, listenAddr)
}

func verifyEnvKeySourcesAndHelpHygiene(t *testing.T, otsBin string, mr *miniredis.Miniredis, ctRedis, rawKey, keyFile, listenAddr string) {
	t.Helper()

	// --help must never echo SMTP_PASSWORD value.
	// #nosec G204 -- Invokes freshly compiled test binary with --help
	helpCmd := exec.CommandContext(t.Context(), otsBin, "--help")
	helpCmd.Env = append(os.Environ(), "SMTP_PASSWORD=secret-env-must-not-appear-in-help")
	helpOut, _ := helpCmd.CombinedOutput()
	assert.NotContains(t, string(helpOut), "secret-env-must-not-appear-in-help")

	// Reject inline v1:gcm: inside REDIS_URL with ExitAuthError.
	// #nosec G204 -- Invokes freshly compiled test binary
	badURLCmd := exec.CommandContext(t.Context(), otsBin, "--storage-type", "redis://:v1:gcm:AbCd/EfGh=@"+mr.Addr()+"/0")
	_, badURLErr := badURLCmd.CombinedOutput()
	require.Error(t, badURLErr)
	var urlExitErr *exec.ExitError
	require.ErrorAs(t, badURLErr, &urlExitErr)
	assert.Equal(t, ExitAuthError, urlExitErr.ExitCode())

	// Verify SECRETPROTECTOR_KEY_FILE and SECRETPROTECTOR_MASTER_KEY env vars both allow booting against RequireAuth miniredis.
	for _, tc := range []struct {
		name string
		env  []string
	}{
		{name: "SECRETPROTECTOR_KEY_FILE", env: []string{"SECRETPROTECTOR_KEY_FILE=" + keyFile, "SECRETPROTECTOR_MASTER_KEY="}},
		{name: "SECRETPROTECTOR_MASTER_KEY", env: []string{"SECRETPROTECTOR_KEY_FILE=", "SECRETPROTECTOR_MASTER_KEY=" + rawKey}},
	} {
		// Allocate fresh port for each boot.
		ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
		require.NoError(t, err)
		addr := ln.Addr().String()
		require.NoError(t, ln.Close())

		// #nosec G204 -- Test launches freshly compiled ots binary
		proc := exec.CommandContext(t.Context(), otsBin, "--listen", addr, "--storage-type", "redis://"+mr.Addr()+"/0", "--require-encrypted-secrets")
		proc.Env = append(append(os.Environ(), "REDIS_PASSWORD="+ctRedis), tc.env...)
		var stdErr syncBuffer
		proc.Stderr = &stdErr
		require.NoError(t, proc.Start(), tc.name)
		waitForHTTPOK(t, "http://"+addr+"/api/healthz", proc, &stdErr)
		_ = proc.Process.Kill()
		_, _ = proc.Process.Wait()
	}
	_ = listenAddr
}
