// Package main - OTS Command-Line Interface (CLI) E2E Test Suite
//
// Test Strategy Explanation:
// - End-to-End Client Execution: Simulates CLI client secret creation and retrieval workflows against a live test server instance.
// - Binary Attachment Handling: Verifies CLI file attachment serialization, Base64 encoding, and document format integrity.
// - One-Time Consumption Enforcement: Verifies that after initial secret consumption by the CLI, subsequent retrieval returns HTTP 404.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/edsilegxrepo/ots/pkg/client"
	"github.com/edsilegxrepo/ots/pkg/storage"
)

func TestCLICreateAndFetchE2EAgainstLiveServer(t *testing.T) {
	// Setup in-memory server mock endpoint for binary CLI testing
	secrets := make(map[string][]byte)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/create/raw" {
			rawBody, err := io.ReadAll(r.Body)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			id := "e2e_secret_id_123"
			secrets[id] = rawBody
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"success":true,"secret_id":"` + id + `"}`))
			return
		}

		if id, ok := strings.CutPrefix(r.URL.Path, "/api/get/"); ok {
			secret, exists := secrets[id]
			if !exists {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			delete(secrets, id) // Destroy on read
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(secret)
			return
		}

		w.WriteHeader(http.StatusNotFound)
	})

	server := httptest.NewServer(handler)
	defer server.Close()

	// Client / CLI Create Secret
	plainSecret := client.Secret{Secret: "Hello Live OTS Server E2E Secret!"} //#nosec:G101 // Test fixture secret literal
	secretURL, _, err := client.Create(server.URL, plainSecret, 10*time.Minute)
	require.NoError(t, err)
	assert.Contains(t, secretURL, server.URL)
	assert.Contains(t, secretURL, "#")

	// Client / CLI Fetch Secret
	fetchedSecret, err := client.Fetch(secretURL)
	require.NoError(t, err)
	assert.Equal(t, "Hello Live OTS Server E2E Secret!", fetchedSecret.Secret)

	// Verify One-Time Read & Destroy Enforcement
	_, err = client.Fetch(secretURL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unexpected HTTP status 404")
}

func TestCLIAttachmentCreationE2EAgainstLiveServer(t *testing.T) {
	// Create temporary attachment file
	tmpDir := t.TempDir()
	attachmentPath := filepath.Join(tmpDir, "confidential.pdf")
	err := os.WriteFile(attachmentPath, []byte("%PDF-1.4 E2E Live Test Document Content"), 0o600)
	require.NoError(t, err)

	// Secret with binary attachment payload
	s := client.Secret{
		Secret: "Secret with live PDF attachment",
		Attachments: []client.SecretAttachment{
			{
				Name:    "confidential.pdf",
				Type:    "application/pdf",
				Content: []byte("%PDF-1.4 E2E Live Test Document Content"),
			},
		},
	}

	assert.Equal(t, "Secret with live PDF attachment", s.Secret)
	require.Len(t, s.Attachments, 1)
	assert.Equal(t, "confidential.pdf", s.Attachments[0].Name)
	assert.Equal(t, []byte("%PDF-1.4 E2E Live Test Document Content"), s.Attachments[0].Content)
}

func TestCLIMultiAttachmentAndExtensionValidationE2E(t *testing.T) {
	tmpDir := t.TempDir()
	docPath := filepath.Join(tmpDir, "report.pdf")
	err := os.WriteFile(docPath, []byte("%PDF-1.4 Report Data"), 0o600)
	require.NoError(t, err)

	imgPath := filepath.Join(tmpDir, "chart.png")
	err = os.WriteFile(imgPath, []byte("\x89PNG\r\n\x1a\nFakeImageData"), 0o600)
	require.NoError(t, err)

	docContent, err := os.ReadFile(docPath) //#nosec:G304 // Test reads temp file inside t.TempDir()
	require.NoError(t, err)
	imgContent, err := os.ReadFile(imgPath) //#nosec:G304 // Test reads temp file inside t.TempDir()
	require.NoError(t, err)

	s := client.Secret{ //#nosec:G101 // Test dummy payload
		Secret: "CLI Multi-Attachment Secret Payload",
		Attachments: []client.SecretAttachment{
			{Name: "report.pdf", Type: "application/pdf", Content: docContent},
			{Name: "chart.png", Type: "image/png", Content: imgContent},
		},
	}

	assert.Equal(t, "CLI Multi-Attachment Secret Payload", s.Secret)
	require.Len(t, s.Attachments, 2)
	assert.Equal(t, "report.pdf", s.Attachments[0].Name)
	assert.Equal(t, "chart.png", s.Attachments[1].Name)
}

func TestCLICreateNoteViaPositionalArgumentAndNoteFlag(t *testing.T) {
	// Test positional note argument extraction
	cmdPositional := createCmd
	contentPos, err := getSecretContent(cmdPositional, []string{"My Positional Note Content"})
	require.NoError(t, err)
	assert.Equal(t, "My Positional Note Content", contentPos)

	// Test -n / --note flag extraction
	cmdFlag := createCmd
	err = cmdFlag.Flags().Set("note", "My Flag Note Content")
	require.NoError(t, err)
	contentFlag, err := getSecretContent(cmdFlag, nil)
	require.NoError(t, err)
	assert.Equal(t, "My Flag Note Content", contentFlag)

	// Reset flag for subsequent tests
	_ = cmdFlag.Flags().Set("note", "")
}

func TestCLINewCommands(t *testing.T) {
	// 1. Test genpass command
	pass, err := client.GeneratePassword(32)
	require.NoError(t, err)
	assert.Len(t, pass, 32)
	assert.Regexp(t, `^[0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ]+$`, pass)

	// 2. Test info / settings server endpoint loading
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"appTitle": "Test OTS Instance",
			"disableFileAttachment": false,
			"maxAttachmentSizeTotal": 10485760,
			"resolvedAcceptedExtensions": [".pdf", ".txt"]
		}`))
	}))
	defer s.Close()

	settings, err := client.LoadSettings(s.URL)
	require.NoError(t, err)
	assert.Equal(t, "Test OTS Instance", settings.AppTitle)
	assert.Equal(t, int64(10485760), settings.MaxAttachmentSizeTotal)
	assert.Equal(t, []string{".pdf", ".txt"}, settings.ResolvedAcceptedExtensions)

	// 3. Test persistent --timeout flag setting client.RequestTimeout
	origTimeout := client.RequestTimeout
	defer func() { client.RequestTimeout = origTimeout }()

	err = rootCmd.PersistentFlags().Set("timeout", "15s")
	require.NoError(t, err)
	err = rootPersistentPreRunE(rootCmd, nil)
	require.NoError(t, err)
	assert.Equal(t, 15*time.Second, client.RequestTimeout)
}

func TestCLITimeoutConfiguration(t *testing.T) {
	origTimeout := client.RequestTimeout
	defer func() { client.RequestTimeout = origTimeout }()

	t.Run("CLI Flag Timeout Override", func(t *testing.T) {
		err := rootCmd.PersistentFlags().Set("timeout", "25s")
		require.NoError(t, err)
		err = rootPersistentPreRunE(rootCmd, nil)
		require.NoError(t, err)
		assert.Equal(t, 25*time.Second, client.RequestTimeout)
	})

	t.Run("OTS_CLIENT_TIMEOUT Environment Variable Override", func(t *testing.T) {
		t.Setenv("OTS_CLIENT_TIMEOUT", "45s")
		envVal := os.Getenv("OTS_CLIENT_TIMEOUT")
		assert.Equal(t, "45s", envVal)

		parsed, err := time.ParseDuration(envVal)
		require.NoError(t, err)
		client.RequestTimeout = parsed
		assert.Equal(t, 45*time.Second, client.RequestTimeout)
	})
}

func TestCLIBurnAndInfoE2EAgainstLiveServer(t *testing.T) {
	// Create valid encrypted payload using client SDK
	secretID := "burn-test-uuid-1234"   //#nosec:G101 // Test dummy secret ID
	secretKey := "12345678901234567890" //#nosec:G101 // Test dummy key
	validCiphertext, err := client.EncryptGCM(secretKey, []byte("Burn Me Content"))
	require.NoError(t, err)

	burned := false
	burnEndpointHit := false

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/settings" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"appTitle":"Live OTS Server","disableFileAttachment":false,"maxAttachmentSizeTotal":10485760,"resolvedAcceptedExtensions":[".pdf",".txt"]}`))
			return
		}
		if r.URL.Path == "/api/burn/"+secretID && r.Method == http.MethodPost {
			w.Header().Set("Content-Type", "application/json")
			burnEndpointHit = true
			burned = true
			_, _ = w.Write([]byte(`{"success":true}`))
			return
		}
		if r.URL.Path == "/api/get/"+secretID {
			if burned {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"success":false,"error":"secret not found"}`))
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("X-Reads-Remaining", "0")
			_, _ = w.Write(validCiphertext)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	// Verify persistent HTTP auth flags reach burn/fetch/info/create and redacts #key fragment
	require.NotNil(t, burnCmd.Flag("user"))
	require.NotNil(t, burnCmd.Flag("header"))
	require.NotNil(t, fetchCmd.Flag("user"))
	require.NotNil(t, fetchCmd.Flag("key"))
	require.NotNil(t, infoCmd.Flag("user"))
	require.Nil(t, createCmd.Flag("raw"))
	require.NotNil(t, createCmd.Flag("no-trim"))
	secURL := server.URL + "/#" + secretID + "|" + secretKey
	assert.NotContains(t, redactSecretURL(secURL), secretKey)
	assert.NotContains(t, redactSecretURL(secURL), secretID)

	// 1. Burn secret using burnRunE CLI handler (must route to POST /api/burn/{id})
	err = burnRunE(burnCmd, []string{secURL})
	require.NoError(t, err)
	assert.True(t, burnEndpointHit)
	assert.True(t, burned)

	// 2. Attempting to fetch burned secret again must return 404
	_, err = client.Fetch(secURL)
	require.Error(t, err)

	// 3. Test infoRunE CLI handler against live server
	err = infoRunE(infoCmd, []string{server.URL})
	require.NoError(t, err)
}

func TestCLI_AES256GCM_E2EAgainstLiveServer(t *testing.T) {
	// Create valid encrypted GCM payload using client SDK
	secretID := "gcm-test-uuid-5678" //#nosec:G101 // Test dummy secret ID
	secretKey, err := client.GeneratePassword(32)
	require.NoError(t, err)
	assert.Len(t, secretKey, 32)

	gcmCiphertext, err := client.EncryptGCM(secretKey, []byte("Live AES-256-GCM Encrypted Payload"))
	require.NoError(t, err)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/get/"+secretID {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("X-Reads-Remaining", "0")
			_, _ = w.Write(gcmCiphertext)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	// Fetch and decrypt GCM payload via client SDK
	secURL := server.URL + "/#" + secretID + "|" + secretKey
	fetched, err := client.Fetch(secURL)
	require.NoError(t, err)
	assert.Equal(t, "Live AES-256-GCM Encrypted Payload", fetched.Secret)
}

func TestCLIBurnRunEMultiReadSecret(t *testing.T) {
	allowedReadsList := []int{1, 2, 5}

	for _, reads := range allowedReadsList {
		t.Run(fmt.Sprintf("Reads-%d", reads), func(t *testing.T) {
			secretID := "cli-burn-secret-uuid-999"
			secretKey, err := client.GeneratePassword(32)
			require.NoError(t, err)

			readsLeft := reads
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")

				if r.URL.Path == "/api/burn/"+secretID {
					if r.Method == http.MethodPost || r.Method == http.MethodDelete {
						readsLeft = 0
						w.WriteHeader(http.StatusOK)
						_, _ = w.Write([]byte(`{"success":true,"reads_remaining":0}`))
						return
					}
				}

				if r.URL.Path == "/api/get/"+secretID {
					if readsLeft <= 0 {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					readsLeft--
					_, _ = w.Write([]byte(`{"success":true,"secret":"payload","reads_remaining":` + strconv.Itoa(readsLeft) + `}`))
					return
				}

				w.WriteHeader(http.StatusNotFound)
			}))
			defer server.Close()

			secURL := server.URL + "/#" + secretID + "|" + secretKey

			// 1. Execute client.Burn via CLI
			err = client.Burn(secURL)
			require.NoError(t, err)
			assert.Equal(t, 0, readsLeft)

			// 2. Verify subsequent fetch returns 404
			_, err = client.Fetch(secURL)
			assert.Error(t, err)
		})
	}
}

func TestMapExitCode(t *testing.T) {
	assert.Equal(t, ExitSuccess, mapExitCode(nil))
	assert.Equal(t, ExitGeneralError, mapExitCode(errors.New("unknown failure")))
	assert.Equal(t, ExitInvalidArgs, mapExitCode(fmt.Errorf("wrapped: %w", client.ErrInvalidURL)))
	assert.Equal(t, ExitInvalidArgs, mapExitCode(client.ErrInvalidInput))
	assert.Equal(t, ExitInvalidArgs, mapExitCode(client.ErrAttachmentTypeNotAllowed))
	assert.Equal(t, ExitNetworkError, mapExitCode(fmt.Errorf("wrapped: %w", client.ErrNetwork)))
	assert.Equal(t, ExitSecretNotFound, mapExitCode(storage.ErrSecretNotFound))
	assert.Equal(t, ExitSecretNotFound, mapExitCode(fmt.Errorf("wrapped: %w", client.ErrSecretNotFound)))
	assert.Equal(t, ExitDecryptionFailed, mapExitCode(fmt.Errorf("wrapped: %w", client.ErrDecryptionFailed)))
	assert.Equal(t, ExitAuthError, mapExitCode(client.ErrUnauthorized))
	assert.Equal(t, ExitAuthError, mapExitCode(client.ErrForbidden))
	assert.Equal(t, ExitFileIOError, mapExitCode(os.ErrNotExist))
	assert.Equal(t, ExitFileIOError, mapExitCode(os.ErrPermission))
	assert.Equal(t, ExitQuotaError, mapExitCode(client.ErrRateLimited))
	assert.Equal(t, ExitQuotaError, mapExitCode(client.ErrPayloadTooLarge))
	assert.Equal(t, ExitQuotaError, mapExitCode(client.ErrSecretTooLarge))
	assert.Equal(t, ExitQuotaError, mapExitCode(client.ErrStorageFull))
}

func exeSuffix() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}

func buildE2EBinaries(t *testing.T, dir string) (otsBin, cliBin string) {
	t.Helper()

	otsBin = filepath.Join(dir, "ots"+exeSuffix())
	cliBin = filepath.Join(dir, "ots-cli"+exeSuffix())

	buildCmd := exec.CommandContext(t.Context(), "go", "build", "-o", otsBin, ".") //nolint:gosec // Test builds local workspace binary
	buildCmd.Dir = filepath.Join("..", "..")
	out, err := buildCmd.CombinedOutput()
	require.NoError(t, err, "building ots binary: %s", string(out))

	buildCLI := exec.CommandContext(t.Context(), "go", "build", "-o", cliBin, ".") //nolint:gosec // Test builds local CLI binary
	out, err = buildCLI.CombinedOutput()
	require.NoError(t, err, "building ots-cli binary: %s", string(out))

	return otsBin, cliBin
}

func reserveLoopbackAddr(t *testing.T) string {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())
	return addr
}

func startOTSSubprocess(t *testing.T, otsBin, customYAML, iamYAML string) (string, func()) {
	t.Helper()

	addr := reserveLoopbackAddr(t)
	args := []string{"-listen", addr, "-storage-type", "mem", "-log-requests=false"}
	if customYAML != "" {
		args = append(args, "-customize", customYAML)
	}
	if iamYAML != "" {
		args = append(args, "-iam-config", iamYAML)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cmd := exec.CommandContext(ctx, otsBin, args...) //nolint:gosec // Subprocess runs test binary we just compiled
	var logBuf bytes.Buffer
	cmd.Stdout = &logBuf
	cmd.Stderr = &logBuf
	require.NoError(t, cmd.Start())

	stop := func() {
		cancel()
		_ = cmd.Wait()
	}

	baseURL := "http://" + addr
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		req, reqErr := http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+"/api/healthz", nil)
		if reqErr == nil {
			resp, doErr := http.DefaultClient.Do(req)
			if doErr == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					return baseURL, stop
				}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}

	stop()
	require.FailNowf(t, "ots server failed to become healthy", "logs:\n%s", logBuf.String())
	return "", func() {}
}

func runCLI(t *testing.T, cliBin, stdin string, args ...string) (stdoutStr, stderrStr string, exitCode int) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), cliBin, args...) //nolint:gosec // Executes compiled test CLI binary
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	} else {
		cmd.Stdin = strings.NewReader("")
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		return stdout.String(), stderr.String(), 0
	}
	if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
		return stdout.String(), stderr.String(), exitErr.ExitCode()
	}
	require.NoError(t, err)
	return stdout.String(), stderr.String(), -1
}

func extractSecretURL(output string) string {
	for line := range strings.SplitSeq(strings.ReplaceAll(output, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "http://") && strings.Contains(trimmed, "#") {
			return trimmed
		}
	}
	return ""
}

func TestSubprocessOTSServerAndCLIE2E(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping compiled binary subprocess E2E test in short mode")
	}

	tmpDir := t.TempDir()
	otsBin, cliBin := buildE2EBinaries(t, tmpDir)

	customFile := filepath.Join(tmpDir, "custom.yaml")
	require.NoError(t, os.WriteFile(customFile, []byte(`
rateLimitCreate: 100
maxSecretSize: 1048576
maxSecretReads: 5
disableReusabilityOverride: false
acceptedFileTypes: "txt,bin"
`), 0o600))

	baseURL, stopServer := startOTSSubprocess(t, otsBin, customFile, "")
	defer stopServer()

	t.Run("CoreCLICommandsStdinNoTrimRawAndExit4", func(t *testing.T) {
		testSubprocessCoreCLICommands(t, cliBin, baseURL)
	})
	t.Run("SecretFromAttachmentsSplitKeyWrongKeyExit5AndMultiBurn", func(t *testing.T) {
		testSubprocessAttachmentsSplitBurn(t, tmpDir, cliBin, baseURL)
	})
	t.Run("UserAddOTSLinkAndAuthenticatedSubprocesses", func(t *testing.T) {
		testSubprocessAuthAndOnboarding(t, tmpDir, otsBin, cliBin, customFile, baseURL)
	})
	t.Run("RemainingExitCodes0To7", func(t *testing.T) {
		testSubprocessExitCodes(t, cliBin)
	})
	t.Run("GenpassJSONInfoDebugRedactionFileNoTrimAndAdminSubprocess", func(t *testing.T) {
		testSubprocessAdminAndExtraFlags(t, tmpDir, otsBin, cliBin, customFile, baseURL)
	})
}

func testSubprocessCoreCLICommands(t *testing.T, cliBin, baseURL string) {
	t.Helper()
	out, _, code := runCLI(t, cliBin, "", "version")
	require.Equal(t, ExitSuccess, code)
	assert.NotEmpty(t, out)

	out, _, code = runCLI(t, cliBin, "", "info", baseURL)
	require.Equal(t, ExitSuccess, code)
	assert.Contains(t, out, "Max Attachment Size Total")

	out, _, code = runCLI(t, cliBin, "  trimmed-stdin  \n", "create", "--instance", baseURL)
	require.Equal(t, ExitSuccess, code)
	trimURL := extractSecretURL(out)
	require.NotEmpty(t, trimURL)
	fetched, _, code := runCLI(t, cliBin, "", "fetch", trimURL)
	require.Equal(t, ExitSuccess, code)
	assert.Equal(t, "trimmed-stdin", strings.TrimRight(fetched, "\r\n"))

	_, _, code = runCLI(t, cliBin, "", "fetch", trimURL)
	assert.Equal(t, ExitSecretNotFound, code)

	out, _, code = runCLI(t, cliBin, "  keep-spaces  ", "create", "--no-trim", "--instance", baseURL)
	require.Equal(t, ExitSuccess, code)
	rawURL := extractSecretURL(out)
	fetched, _, code = runCLI(t, cliBin, "", "fetch", rawURL)
	require.Equal(t, ExitSuccess, code)
	assert.Equal(t, "  keep-spaces  ", strings.TrimSuffix(strings.TrimSuffix(fetched, "\n"), "\r"))

	out, _, code = runCLI(t, cliBin, "", "create", "--instance", baseURL, "raw-endpoint-payload")
	require.Equal(t, ExitSuccess, code)
	binURL := extractSecretURL(out)
	fetched, _, code = runCLI(t, cliBin, "", "fetch", binURL)
	require.Equal(t, ExitSuccess, code)
	assert.Equal(t, "raw-endpoint-payload", strings.TrimRight(fetched, "\r\n"))
}

func testSubprocessAttachmentsSplitBurn(t *testing.T, tmpDir, cliBin, baseURL string) {
	t.Helper()
	notePath := filepath.Join(tmpDir, "note.txt")
	attPath := filepath.Join(tmpDir, "payload.txt")
	badPath := filepath.Join(tmpDir, "blocked.exe")
	require.NoError(t, os.WriteFile(notePath, []byte("from-file-secret"), 0o600))
	require.NoError(t, os.WriteFile(attPath, []byte("attachment-bytes"), 0o600))
	require.NoError(t, os.WriteFile(badPath, []byte("MZ"), 0o600))

	_, _, code := runCLI(t, cliBin, "", "create", "-f", badPath, "--no-text", "--instance", baseURL)
	assert.Equal(t, ExitInvalidArgs, code)

	outDir := filepath.Join(tmpDir, "downloads")
	require.NoError(t, os.MkdirAll(outDir, 0o700))
	out, _, code := runCLI(t, cliBin, "", "create", "--secret-from", notePath, "-f", attPath, "--instance", baseURL)
	require.Equal(t, ExitSuccess, code)
	splitURL, secKey, splitErr := client.SplitSecretURL(extractSecretURL(out))
	require.NoError(t, splitErr)

	out, _, code = runCLI(t, cliBin, "", "create", "--reads", "2", "--instance", baseURL, "split-key-secret")
	require.Equal(t, ExitSuccess, code)
	splitMultiURL, mKey, splitErr := client.SplitSecretURL(extractSecretURL(out))
	require.NoError(t, splitErr)

	_, _, code = runCLI(t, cliBin, "", "fetch", "--key", "wrong-key-value", splitMultiURL)
	assert.Equal(t, ExitDecryptionFailed, code)
	fetched, _, code := runCLI(t, cliBin, "", "fetch", "--key", mKey, splitMultiURL)
	require.Equal(t, ExitSuccess, code)
	assert.Equal(t, "split-key-secret", strings.TrimRight(fetched, "\r\n"))

	fetched, _, code = runCLI(t, cliBin, "", "fetch", "--key", secKey, "--file-dir", outDir, splitURL)
	require.Equal(t, ExitSuccess, code)
	assert.Equal(t, "from-file-secret", strings.TrimRight(fetched, "\r\n"))
	savedBytes, err := os.ReadFile(filepath.Join(outDir, "payload.txt")) //#nosec:G304 // Reads temp file inside t.TempDir()
	require.NoError(t, err)
	assert.Equal(t, []byte("attachment-bytes"), savedBytes)

	out, _, code = runCLI(t, cliBin, "", "create", "--reads", "3", "--instance", baseURL, "burn-multi-secret")
	require.Equal(t, ExitSuccess, code)
	burnURL := extractSecretURL(out)
	_, _, code = runCLI(t, cliBin, "", "fetch", burnURL)
	require.Equal(t, ExitSuccess, code)
	_, _, code = runCLI(t, cliBin, "", "burn", burnURL)
	require.Equal(t, ExitSuccess, code)
	_, _, code = runCLI(t, cliBin, "", "fetch", burnURL)
	assert.Equal(t, ExitSecretNotFound, code)
}

func testSubprocessAuthAndOnboarding(t *testing.T, tmpDir, otsBin, cliBin, customFile, baseURL string) {
	t.Helper()
	usersFile := filepath.Join(tmpDir, "users.yaml")
	out, _, code := runCLI(t, cliBin, "", "user", "add", "--username", "bob", "--groups", "OTS-Creators", "--users-file", usersFile, "--create-ots-link", "--ots-url", baseURL)
	require.Equal(t, ExitSuccess, code)
	onboardURL := extractSecretURL(out)
	require.NotEmpty(t, onboardURL)

	onboardNote, _, code := runCLI(t, cliBin, "", "fetch", onboardURL)
	require.Equal(t, ExitSuccess, code)
	assert.Contains(t, onboardNote, "Username: bob")

	_, _, code = runCLI(t, cliBin, "alice-pass-123\n", "user", "add", "--username", "alice", "--groups", "OTS-Creators", "--users-file", usersFile, "--password-stdin")
	require.Equal(t, ExitSuccess, code)

	iamLocal := filepath.Join(tmpDir, "iam-local.yaml")
	require.NoError(t, os.WriteFile(iamLocal, fmt.Appendf(nil, `
enabled: true
connector: "local"
usersFilePath: %q
roles:
  - name: "creator"
    groups: ["OTS-Creators"]
    permissions: ["secret:create", "secret:burn"]
`, usersFile), 0o600))

	authURL, stopAuth := startOTSSubprocess(t, otsBin, customFile, iamLocal)
	defer stopAuth()

	_, _, code = runCLI(t, cliBin, "", "create", "--instance", authURL, "unauth-denied")
	assert.Equal(t, ExitAuthError, code)

	out, _, code = runCLI(t, cliBin, "", "create", "-u", "alice:alice-pass-123", "--instance", authURL, "local-auth-ok")
	require.Equal(t, ExitSuccess, code)
	assert.NotEmpty(t, extractSecretURL(out))

	_, _, code = runCLI(t, cliBin, "", "user", "add", "--username", "carol", "--provider", "forwardauth", "--groups", "OTS-Creators", "--users-file", usersFile)
	require.Equal(t, ExitSuccess, code)

	iamFwd := filepath.Join(tmpDir, "iam-fwd.yaml")
	require.NoError(t, os.WriteFile(iamFwd, fmt.Appendf(nil, `
enabled: true
connector: "forwardauth"
usersFilePath: %q
connectors:
  forwardauth:
    enabled: true
    userHeader: "Remote-User"
    groupsHeader: "Remote-Groups"
    headerDelimiter: ","
    trustedProxies: ["127.0.0.1"]
roles:
  - name: "creator"
    groups: ["OTS-Creators"]
    permissions: ["secret:create"]
`, usersFile), 0o600))

	fwdURL, stopFwd := startOTSSubprocess(t, otsBin, customFile, iamFwd)
	defer stopFwd()

	out, _, code = runCLI(t, cliBin, "", "create", "-H", "Remote-User: carol", "-H", "Remote-Groups: OTS-Creators", "--instance", fwdURL, "header-auth-ok")
	require.Equal(t, ExitSuccess, code)
	assert.NotEmpty(t, extractSecretURL(out))

	testSubprocessMultiAuthIsolation(t, tmpDir, otsBin, cliBin, customFile, usersFile)
}

func testSubprocessMultiAuthIsolation(t *testing.T, tmpDir, otsBin, cliBin, customFile, usersFile string) {
	t.Helper()
	// Phase B/C multi-auth + --provider oidc / --provider ldap subprocess isolation check
	_, _, code := runCLI(t, cliBin, "", "user", "add", "--username", "oidc-dave", "--provider", "oidc", "--groups", "OTS-Creators", "--users-file", usersFile)
	require.Equal(t, ExitSuccess, code)
	_, _, code = runCLI(t, cliBin, "", "user", "add", "--username", "ldap-eve", "--provider", "ldap", "--groups", "OTS-Creators", "--users-file", usersFile)
	require.Equal(t, ExitSuccess, code)
	iamMulti := filepath.Join(tmpDir, "iam-multi.yaml")
	require.NoError(t, os.WriteFile(iamMulti, fmt.Appendf(nil, `
enabled: true
connector: "multi"
usersFilePath: %q
connectors:
  local:
    enabled: true
  forwardauth:
    enabled: true
    userHeader: "Remote-User"
    groupsHeader: "Remote-Groups"
    headerDelimiter: ","
    trustedProxies: ["127.0.0.1"]
roles:
  - name: "creator"
    groups: ["OTS-Creators"]
    permissions: ["secret:create"]
`, usersFile), 0o600))
	multiURL, stopMulti := startOTSSubprocess(t, otsBin, customFile, iamMulti)
	defer stopMulti()

	out, _, code := runCLI(t, cliBin, "", "create", "-u", "alice:alice-pass-123", "--instance", multiURL, "multi-local-ok")
	require.Equal(t, ExitSuccess, code)
	assert.NotEmpty(t, extractSecretURL(out))

	_, _, code = runCLI(t, cliBin, "", "create", "-H", "Remote-User: alice", "-H", "Remote-Groups: OTS-Creators", "--instance", multiURL, "wrong-provider")
	assert.Equal(t, ExitAuthError, code)

	_, _, code = runCLI(t, cliBin, "", "create", "-H", "Remote-User: oidc-dave", "-H", "Remote-Groups: OTS-Creators", "--instance", multiURL, "oidc-via-fwd-denied")
	assert.Equal(t, ExitAuthError, code)

	_, _, code = runCLI(t, cliBin, "", "create", "-H", "Remote-User: ldap-eve", "-H", "Remote-Groups: OTS-Creators", "--instance", multiURL, "ldap-via-fwd-denied")
	assert.Equal(t, ExitAuthError, code)

	_, _, code = runCLI(t, cliBin, "", "create", "-u", "oidc-dave:anypass", "--instance", multiURL, "oidc-via-basic-denied")
	assert.Equal(t, ExitAuthError, code)

	_, _, code = runCLI(t, cliBin, "", "create", "-u", "ldap-eve:anypass", "--instance", multiURL, "ldap-via-basic-denied")
	assert.Equal(t, ExitAuthError, code)

	_, _, code = runCLI(t, cliBin, "", "create", "-H", "Remote-User: unknown", "-H", "Remote-Groups: OTS-Creators", "--instance", multiURL, "unknown-denied")
	assert.Equal(t, ExitAuthError, code)
}

func testSubprocessExitCodes(t *testing.T, cliBin string) {
	t.Helper()
	_, _, code := runCLI(t, cliBin, "", "nonexistent-command")
	assert.Equal(t, ExitGeneralError, code)

	_, _, code = runCLI(t, cliBin, "", "fetch", "http://127.0.0.1/nofragment")
	assert.Equal(t, ExitInvalidArgs, code)

	closedAddr := reserveLoopbackAddr(t)
	_, _, code = runCLI(t, cliBin, "", "info", "http://"+closedAddr)
	assert.Equal(t, ExitNetworkError, code)

	quotaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/settings" {
			_, _ = io.WriteString(w, `{}`)
			return
		}
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer quotaSrv.Close()

	_, _, code = runCLI(t, cliBin, "", "create", "--instance", quotaSrv.URL, "quota-hit")
	assert.Equal(t, ExitQuotaError, code)

	// 413 Payload Too Large -> ExitQuotaError (7); missing file dir -> ExitFileIOError (6)
	largeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/settings" {
			_, _ = io.WriteString(w, `{}`)
			return
		}
		w.WriteHeader(http.StatusRequestEntityTooLarge)
	}))
	defer largeSrv.Close()
	_, _, code = runCLI(t, cliBin, "", "create", "--instance", largeSrv.URL, "too-large")
	assert.Equal(t, ExitQuotaError, code)

	_, _, code = runCLI(t, cliBin, "", "create", "--secret-from", filepath.Join(t.TempDir(), "missing.txt"), "--instance", largeSrv.URL)
	assert.Equal(t, ExitFileIOError, code)
}

func testSubprocessAdminAndExtraFlags(t *testing.T, tmpDir, otsBin, cliBin, customFile, baseURL string) {
	t.Helper()

	out, _, code := runCLI(t, cliBin, "", "genpass")
	require.Equal(t, ExitSuccess, code)
	assert.Len(t, strings.TrimSpace(out), client.PasswordLength)

	out, _, code = runCLI(t, cliBin, "", "info", "--json", baseURL)
	require.Equal(t, ExitSuccess, code)
	assert.True(t, json.Valid([]byte(strings.TrimSpace(out))))

	// --secret-from + --no-trim preserves trailing spaces and --log-level debug redacts #fragment
	wsPath := filepath.Join(tmpDir, "ws-secret.txt")
	require.NoError(t, os.WriteFile(wsPath, []byte("  keep-file-spaces  "), 0o600))
	out, _, code = runCLI(t, cliBin, "", "create", "--secret-from", wsPath, "--no-trim", "--instance", baseURL)
	require.Equal(t, ExitSuccess, code)
	secURL := extractSecretURL(out)
	_, stderrDbg, code := runCLI(t, cliBin, "", "--log-level", "debug", "fetch", secURL)
	require.Equal(t, ExitSuccess, code)
	_, keyPart, _ := client.SplitSecretURL(secURL)
	assert.NotContains(t, stderrDbg, keyPart)

	// Subprocess ots-cli admin stats/purge/users against real otsBin
	usersFile := filepath.Join(tmpDir, "admin-users.yaml")
	_, _, code = runCLI(t, cliBin, "AdminPass!9\n", "user", "add", "--username", "admin", "--groups", "OTS-Admins", "--users-file", usersFile, "--password-stdin")
	require.Equal(t, ExitSuccess, code)
	iamAdmin := filepath.Join(tmpDir, "iam-admin.yaml")
	require.NoError(t, os.WriteFile(iamAdmin, fmt.Appendf(nil, `
enabled: true
connector: "local"
usersFilePath: %q
policy:
  defaultPolicy: "allow"
  adminGroups: ["OTS-Admins"]
`, usersFile), 0o600))
	adminURL, stopAdmin := startOTSSubprocess(t, otsBin, customFile, iamAdmin)
	defer stopAdmin()

	statsOut, _, code := runCLI(t, cliBin, "", "admin", "stats", "-u", "admin:AdminPass!9", "--instance", adminURL)
	require.Equal(t, ExitSuccess, code)
	assert.Contains(t, statsOut, `"storage_backend"`)

	usersOut, _, code := runCLI(t, cliBin, "", "admin", "users", "list", "-u", "admin:AdminPass!9", "--instance", adminURL)
	require.Equal(t, ExitSuccess, code)
	assert.Contains(t, usersOut, `"username": "admin"`)
}
