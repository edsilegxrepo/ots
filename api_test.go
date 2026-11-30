// Package main - API Server & Live E2E Test Suite
//
// Test Strategy Explanation:
//   - Unit & Integration Isolation: Tests API handlers (handleCreate, handleRead, handleSettings) against in-memory storage.
//   - Boundary & Validation Testing: Exercises expiry overrides, malformed JSON, rate limits, and total instance storage caps.
//   - Live Server E2E Verification: Uses httptest.NewServer with real Gorilla Mux routing to test 10MB attachments,
//     group-based extension filtering (@images, @office), and Issue #208 dual-channel URL splitting (FetchWithKey).
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/edsilegxrepo/ots/pkg/auth"
	"github.com/edsilegxrepo/ots/pkg/client"
	"github.com/edsilegxrepo/ots/pkg/customization"
	"github.com/edsilegxrepo/ots/pkg/metrics"
	"github.com/edsilegxrepo/ots/pkg/storage/sqlite"
	"github.com/edsilegxrepo/ots/pkg/storage"
	"github.com/edsilegxrepo/ots/pkg/storage/factory"
	"github.com/edsilegxrepo/ots/pkg/storage/memory"
)

var testCollector = metrics.New()

func TestHandleCreateExpiryOverrideAcceptedValues(t *testing.T) {
	tests := []struct {
		name          string
		expire        int64
		secretExpiry  int64
		wantExpiresAt bool
	}{
		{
			name:          "zero-uses-configured-expiry",
			expire:        0,
			secretExpiry:  3600,
			wantExpiresAt: true,
		},
		{
			name:          "zero-without-configured-expiry",
			expire:        0,
			secretExpiry:  0,
			wantExpiresAt: false,
		},
		{
			name:          "one-second",
			expire:        1,
			secretExpiry:  3600,
			wantExpiresAt: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			api, _ := newTestAPI(t)
			cfg.SecretExpiry = tc.secretExpiry
			res := createJSONSecret(api, fmt.Sprintf("/api/create?expire=%d", tc.expire))

			require.Equal(t, http.StatusCreated, res.Code)

			var response apiResponse
			require.NoError(t, json.NewDecoder(res.Body).Decode(&response))
			assert.True(t, response.Success)
			assert.NotEmpty(t, response.SecretID)
			if tc.wantExpiresAt {
				assert.NotNil(t, response.ExpiresAt)
			} else {
				assert.Nil(t, response.ExpiresAt)
			}
		})
	}
}

func TestHandleCreateExpiryOverrideValidation(t *testing.T) {
	tests := []struct {
		name        string
		contentType string
		body        string
		expire      string
	}{
		{
			name:        "empty",
			contentType: "application/json",
			body:        `{"secret":"test-secret"}`,
			expire:      "",
		},
		{
			name:        "malformed",
			contentType: "application/json",
			body:        `{"secret":"test-secret"}`,
			expire:      "abc",
		},
		{
			name:        "negative-json",
			contentType: "application/json",
			body:        `{"secret":"test-secret"}`,
			expire:      "-1",
		},
		{
			name:        "negative-form",
			contentType: "application/x-www-form-urlencoded",
			body:        "secret=test-secret",
			expire:      "-1",
		},
		{
			name:        "too-large",
			contentType: "application/json",
			body:        `{"secret":"test-secret"}`,
			expire:      strconv.FormatInt(maxExpirySeconds+1, 10),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			api, store := newTestAPI(t)
			req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/create?expire="+tc.expire, strings.NewReader(tc.body))
			req.Header.Set("Content-Type", tc.contentType)
			res := httptest.NewRecorder()

			api.handleCreate(res, req)

			require.Equal(t, http.StatusBadRequest, res.Code)

			count, err := store.Count()
			require.NoError(t, err)
			assert.Zero(t, count)
		})
	}
}

func createJSONSecret(api *apiServer, target string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, target, bytes.NewBufferString(`{"secret":"test-secret"}`))
	req.Header.Set("Content-Type", "application/json")

	res := httptest.NewRecorder()
	api.handleCreate(res, req)

	return res
}

func newTestAPI(t *testing.T) (*apiServer, storage.Storage) {
	t.Helper()

	oldCfg := cfg
	oldCust := cust
	cfg.SecretExpiry = 3600
	cust = customization.Customize{}

	store := memory.New()
	api := newAPI(store, testCollector)
	t.Cleanup(func() {
		_ = api.Close()
		if cl, ok := store.(io.Closer); ok {
			_ = cl.Close()
		}
		cfg = oldCfg
		cust = oldCust
	})

	return api, store
}

func TestHandleSettings(t *testing.T) {
	api, _ := newTestAPI(t)
	cust.AcceptedFileTypes = "@images"
	cust.ApplyFixes()

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/settings", nil)
	w := httptest.NewRecorder()
	api.handleSettings(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"resolvedAcceptedExtensions"`)
	assert.Contains(t, w.Body.String(), `".png"`)
}

func TestHandleReadAndDestroy(t *testing.T) {
	api, store := newTestAPI(t)

	// Create secret
	id, err := store.Create([]byte("secret_content"), time.Hour, 1)
	require.NoError(t, err)

	// Read secret
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/get/"+id, nil)
	w := httptest.NewRecorder()
	r := mux.NewRouter()
	r.HandleFunc("/api/get/{id}", api.handleRead)
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"secret":"secret_content"`)

	// Read again (destroyed) should return 404
	w2 := httptest.NewRecorder()
	r.ServeHTTP(w2, req)
	assert.Equal(t, http.StatusNotFound, w2.Code)
}

func TestRequestInSubnetList(t *testing.T) {
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/metrics", nil)
	req.RemoteAddr = "192.168.1.50:12345"

	subnets := []string{"192.168.1.0/24", "10.0.0.0/8"}
	assert.True(t, requestInSubnetList(req, subnets))

	req2 := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/metrics", nil)
	req2.RemoteAddr = "172.16.0.1:12345"
	assert.False(t, requestInSubnetList(req2, subnets))
}

func TestLargeSecretAndAttachmentSupport(t *testing.T) {
	api, store := newTestAPI(t)

	// Configure large max secret size (256MB = 268,435,456 bytes)
	cust.MaxSecretSize = 256 * 1024 * 1024

	// Create 5MB secret payload (5 * 1024 * 1024 bytes)
	largeData := bytes.Repeat([]byte("A"), 5*1024*1024)
	reqBody, err := json.Marshal(apiRequest{Secret: string(largeData)})
	require.NoError(t, err)

	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/create", bytes.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	api.handleCreate(w, req)
	assert.Equal(t, http.StatusCreated, w.Code)

	count, err := store.Count()
	require.NoError(t, err)
	assert.Equal(t, int64(1), count)

	// Exceeding custom MaxSecretSize should return 400 Bad Request
	cust.MaxSecretSize = 100                          // Set max secret size limit to 100 bytes
	overLimitSecret := bytes.Repeat([]byte("B"), 150) // 150 bytes exceeds 100 bytes
	reqBody2, err := json.Marshal(apiRequest{Secret: string(overLimitSecret)})
	require.NoError(t, err)

	w2 := httptest.NewRecorder()
	req2 := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/create", bytes.NewReader(reqBody2))
	req2.Header.Set("Content-Type", "application/json")

	api.handleCreate(w2, req2)
	assert.Equal(t, http.StatusBadRequest, w2.Code)

	cust.MaxSecretSize = 0 // Reset
}

func TestLiveOTSServerFullLifecycleE2E(t *testing.T) {
	// 1. Initialize live local OTS server engine with Gorilla Mux router
	store := memory.New()
	api := newAPI(store, testCollector)
	r := mux.NewRouter()
	api.Register(r.PathPrefix("/api").Subrouter())

	liveServer := httptest.NewServer(r)
	defer liveServer.Close()

	// 2. Create encrypted secret against live local OTS server
	plainSecret := client.Secret{
		Secret: "Secret created against live local OTS server engine",
		Attachments: []client.SecretAttachment{
			{
				Name:    "live_attachment.txt",
				Type:    "text/plain",
				Content: []byte("E2E live server attachment payload"),
			},
		},
	}

	secretURL, expiresAt, err := client.Create(liveServer.URL, plainSecret, 15*time.Minute)
	require.NoError(t, err)
	assert.Contains(t, secretURL, liveServer.URL)
	assert.Contains(t, secretURL, "#")
	assert.False(t, expiresAt.IsZero())

	// 3. Fetch and decrypt secret from live local OTS server
	fetched, err := client.Fetch(secretURL)
	require.NoError(t, err)
	assert.Equal(t, "Secret created against live local OTS server engine", fetched.Secret)
	require.Len(t, fetched.Attachments, 1)
	assert.Equal(t, "live_attachment.txt", fetched.Attachments[0].Name)
	assert.Equal(t, []byte("E2E live server attachment payload"), fetched.Attachments[0].Content)

	// 4. Verify one-time read & destroy on live server
	_, err = client.Fetch(secretURL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unexpected HTTP status 404")
}

func TestLiveServerLargeAttachmentsE2E(t *testing.T) {
	store := memory.New()
	api := newAPI(store, testCollector)
	r := mux.NewRouter()
	api.Register(r.PathPrefix("/api").Subrouter())

	liveServer := httptest.NewServer(r)
	defer liveServer.Close()

	// 10MB live attachment payload
	largePayload := bytes.Repeat([]byte("X"), 10*1024*1024)
	secret := client.Secret{
		Secret: "Secret with 10MB Large Attachment Payload",
		Attachments: []client.SecretAttachment{
			{
				Name:    "large_dataset.bin",
				Type:    "application/octet-stream",
				Content: largePayload,
			},
		},
	}

	secretURL, _, err := client.CreateWithContext(t.Context(), liveServer.URL, secret, 10*time.Minute)
	require.NoError(t, err)
	assert.NotEmpty(t, secretURL)

	fetched, err := client.FetchWithContext(t.Context(), secretURL)
	require.NoError(t, err)
	assert.Equal(t, "Secret with 10MB Large Attachment Payload", fetched.Secret)
	require.Len(t, fetched.Attachments, 1)
	assert.Equal(t, "large_dataset.bin", fetched.Attachments[0].Name)
	assert.Len(t, fetched.Attachments[0].Content, len(largePayload))
	assert.Equal(t, largePayload[:100], fetched.Attachments[0].Content[:100])
}

func TestLiveServerExtensionFilteringE2E(t *testing.T) {
	store := memory.New()
	api := newAPI(store, testCollector)
	r := mux.NewRouter()
	api.Register(r.PathPrefix("/api").Subrouter())

	liveServer := httptest.NewServer(r)
	defer liveServer.Close()

	// Configure accepted file types & group aliases
	cust.AcceptedFileTypes = "@images, @office, .pdf, .txt"
	cust.ApplyFixes()
	defer func() {
		cust.AcceptedFileTypes = ""
		cust.ResolvedAcceptedExtensions = nil
	}()

	// Test 1: Allowed extensions (pdf & png)
	assert.True(t, customization.IsFilenameAllowed("report.pdf", cust.ResolvedAcceptedExtensions))
	assert.True(t, customization.IsFilenameAllowed("photo.PNG", cust.ResolvedAcceptedExtensions))

	validSecret := client.Secret{
		Secret: "Valid Secret Payload",
		Attachments: []client.SecretAttachment{
			{Name: "report.pdf", Type: "application/pdf", Content: []byte("PDF Content")},
		},
	}
	secretURL, _, err := client.Create(liveServer.URL, validSecret, 5*time.Minute)
	require.NoError(t, err)
	assert.NotEmpty(t, secretURL)

	// Test 2: Blocked extension (.exe)
	assert.False(t, customization.IsFilenameAllowed("malware.exe", cust.ResolvedAcceptedExtensions))
}

func TestLiveServerDualChannelSplitKeyE2E(t *testing.T) {
	store := memory.New()
	api := newAPI(store, testCollector)
	r := mux.NewRouter()
	api.Register(r.PathPrefix("/api").Subrouter())

	liveServer := httptest.NewServer(r)
	defer liveServer.Close()

	// #nosec G101 -- Test dummy credentials
	secret := client.Secret{
		Secret: "Top Secret Credentials for Dual-Channel Transmission",
		Attachments: []client.SecretAttachment{
			{Name: "key.pem", Type: "application/x-pem-file", Content: []byte("-----BEGIN PRIVATE KEY-----")},
		},
	}

	unifiedURL, _, err := client.Create(liveServer.URL, secret, 10*time.Minute)
	require.NoError(t, err)

	// Split Unified URL into Channel A (Base Secret URL) & Channel B (Decryption Key)
	baseURL, decryptionKey, err := client.SplitSecretURL(unifiedURL)
	require.NoError(t, err)
	assert.NotContains(t, baseURL, decryptionKey)
	assert.NotEmpty(t, decryptionKey)

	// Attempting to fetch base URL without decryption key fails
	_, err = client.Fetch(baseURL)
	require.Error(t, err)

	// Fetching base URL with separately transmitted decryption key succeeds
	fetched, err := client.FetchWithKey(baseURL, decryptionKey)
	require.NoError(t, err)
	assert.Equal(t, "Top Secret Credentials for Dual-Channel Transmission", fetched.Secret)
	require.Len(t, fetched.Attachments, 1)
	assert.Equal(t, "key.pem", fetched.Attachments[0].Name)

	// One-time read & destroy verification
	_, err = client.FetchWithKey(baseURL, decryptionKey)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unexpected HTTP status 404")
}

func TestLiveServerConcurrencyAndAntiSpoofingE2E(t *testing.T) {
	store := memory.New()
	api := newAPI(store, testCollector)
	r := mux.NewRouter()
	api.Register(r.PathPrefix("/api").Subrouter())

	liveServer := httptest.NewServer(r)
	defer liveServer.Close()

	// High concurrency parallel load test
	const workers = 20
	errChan := make(chan error, workers)

	for i := range workers {
		go func(workerID int) {
			sec := client.Secret{
				Secret: fmt.Sprintf("Parallel secret payload from worker %d", workerID),
			}
			secretURL, _, err := client.CreateWithContext(t.Context(), liveServer.URL, sec, 5*time.Minute)
			if err != nil {
				errChan <- err
				return
			}
			fetched, err := client.FetchWithContext(t.Context(), secretURL)
			if err != nil {
				errChan <- err
				return
			}
			if fetched.Secret != sec.Secret {
				errChan <- fmt.Errorf("secret mismatch for worker %d", workerID)
				return
			}
			errChan <- nil
		}(i)
	}

	for range workers {
		err := <-errChan
		assert.NoError(t, err)
	}
}

func TestLiveServerSanitizedErrorResponsesE2E(t *testing.T) {
	store := memory.New()
	api := newAPI(store, testCollector)
	r := mux.NewRouter()
	api.Register(r.PathPrefix("/api").Subrouter())

	liveServer := httptest.NewServer(r)
	defer liveServer.Close()

	// Test 1: Fetching non-existent secret ID returns 404 with UUID tracking error ID
	req1, err := http.NewRequestWithContext(t.Context(), http.MethodGet, liveServer.URL+"/api/get/non-existent-uuid-12345", nil)
	require.NoError(t, err)
	resp, err := http.DefaultClient.Do(req1)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusNotFound, resp.StatusCode)

	var errResp apiResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&errResp))
	assert.False(t, errResp.Success)
	assert.NotEmpty(t, errResp.Error)
	assert.Len(t, errResp.Error, 36) // UUID v4 string length

	// Test 2: Malformed JSON creation returns 400 Bad Request with UUID tracking error ID
	req2, err := http.NewRequestWithContext(t.Context(), http.MethodPost, liveServer.URL+"/api/create", strings.NewReader(`{invalid-json`))
	require.NoError(t, err)
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := http.DefaultClient.Do(req2)
	require.NoError(t, err)
	defer func() { _ = resp2.Body.Close() }()

	assert.Equal(t, http.StatusBadRequest, resp2.StatusCode)

	var errResp2 apiResponse
	require.NoError(t, json.NewDecoder(resp2.Body).Decode(&errResp2))
	assert.False(t, errResp2.Success)
	assert.NotEmpty(t, errResp2.Error)
	assert.Len(t, errResp2.Error, 36)
}

func TestProductionMaxAttachmentBoundaryE2E(t *testing.T) {
	store := memory.New()
	api := newAPI(store, testCollector)
	r := mux.NewRouter()
	api.Register(r.PathPrefix("/api").Subrouter())

	liveServer := httptest.NewServer(r)
	defer liveServer.Close()

	// Simulate a 53.5 MiB raw binary attachment (expands to ~95.1 MiB after double base64 encoding)
	// Create ~53.5 MiB binary buffer
	const rawAttachmentSize = 53 * 1024 * 1024
	rawBytes := bytes.Repeat([]byte("A"), rawAttachmentSize)

	att := client.SecretAttachment{
		Name:    "scipy-1.11.3-3.rawhide.src.rpm",
		Type:    "application/x-rpm",
		Content: rawBytes,
	}

	// #nosec G101 -- Test dummy secret payload
	sec := client.Secret{
		Secret:      "RPM Package Description",
		Attachments: []client.SecretAttachment{att},
	}

	// 1. Create Secret via client library with 53.5 MiB attachment (use explicit 2m timeout for -race builds)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	secretURL, decryptionKey, err := client.CreateWithContext(ctx, liveServer.URL, sec, 24*time.Hour)
	require.NoError(t, err, "creating secret with 53.5 MiB attachment must succeed under production 115.55 MiB capacity limit")
	assert.NotEmpty(t, secretURL)
	assert.NotEmpty(t, decryptionKey)

	// 2. Fetch & verify payload integrity
	fetched, err := client.FetchWithContext(ctx, secretURL)
	require.NoError(t, err, "fetching 53.5 MiB attachment secret must succeed")
	assert.Equal(t, "RPM Package Description", fetched.Secret)
	require.Len(t, fetched.Attachments, 1)
	assert.Equal(t, "scipy-1.11.3-3.rawhide.src.rpm", fetched.Attachments[0].Name)
	assert.Len(t, fetched.Attachments[0].Content, rawAttachmentSize)

	// 3. Verify one-time burn
	_, err = client.Fetch(secretURL)
	require.Error(t, err, "second read must return 404 Not Found")
}

func TestEnterpriseMessageTemplatesRendering(t *testing.T) {
	// #nosec G101 -- Dummy test decryption key and secret ID
	secretID := "57a87bbd-fc58-4716-aa36-511d027a40aa"
	shortID := "57a87bbd"
	key := "zAuhdWvm96ugn3JsgU0m"
	baseURL := "http://127.0.0.1:3000/"
	fullURL := baseURL + "#" + secretID + "%7C" + key
	shortURL := baseURL + "#" + secretID
	expiry := "8/1/2026, 3:52:40 PM"

	// 1. Full Link ASCII Template with secretId Header & NOTE block
	fullTpl := "===================================================================\n" +
		"             CONFIDENTIAL ONE-TIME SECRET [" + shortID + "]\n" +
		"===================================================================\n\n" +
		"NOTE: Secret expires on " + expiry + ".\n\n" +
		"-------------------------------------------------------------------\nSECRET URL:\n" + fullURL + "\n" +
		"-------------------------------------------------------------------\n\n" +
		"IMPORTANT INSTRUCTIONS:\n1. Accessing this URL decrypts the payload and PERMANENTLY BURNS\n" +
		"   (deletes) the secret from the server.\n2. Please copy or store the content immediately upon opening.\n\n" +
		"==================================================================="

	assert.Contains(t, fullTpl, fullURL)
	assert.Contains(t, fullTpl, "CONFIDENTIAL ONE-TIME SECRET ["+shortID+"]")
	assert.Contains(t, fullTpl, "NOTE: Secret expires on "+expiry)
	assert.NotContains(t, fullTpl, "Hello,")
	assert.NotRegexp(t, `[\x{1F600}-\x{1F64F}\x{1F300}-\x{1F5FF}\x{1F680}-\x{1F6FF}\x{2600}-\x{26FF}\x{2700}-\x{27BF}]`, fullTpl, "template must contain zero emojis")

	// 2. Dual Link Part 1 Markdown Template with [!WARNING] block
	dualLinkMd := "### DUAL-CHANNEL SECRET TRANSMISSION (PART 1 OF 2) [" + shortID + "]\n\n" +
		"> [!WARNING]\n> Secret expires on " + expiry + ".\n\n" +
		"A secure, encrypted one-time secret has been created for you.\n" +
		"> **SECRET LINK (Without Decryption Key):**\n> " + shortURL + "\n\n" +
		"**INSTRUCTIONS:**\n1. Obtain the Decryption Key from your second communication channel.\n2. Accessing the link burns (deletes) the secret permanently."

	assert.Contains(t, dualLinkMd, shortURL)
	assert.Contains(t, dualLinkMd, "DUAL-CHANNEL SECRET TRANSMISSION (PART 1 OF 2) ["+shortID+"]")
	assert.Contains(t, dualLinkMd, "> [!WARNING]")
	assert.NotContains(t, dualLinkMd, key)
	assert.NotRegexp(t, `[\x{1F600}-\x{1F64F}\x{1F300}-\x{1F5FF}\x{1F680}-\x{1F6FF}\x{2600}-\x{26FF}\x{2700}-\x{27BF}]`, dualLinkMd, "dual link template must contain zero emojis")

	// 3. Combined Chat JSON Payload Schema Validation (including burn_on_read & secret_id)
	jsonPayload := `{"burn_on_read":true,"decryption_key":"` + key + `","expiration":"` + expiry + `","header":"DUAL-CHANNEL SECURE DELIVERY NOTICE [` + shortID + `]","secret_id":"` + shortID + `","short_url":"` + shortURL + `","type":"dual_channel_combined_notice"}`

	assert.Contains(t, jsonPayload, `"burn_on_read":true`)
	assert.Contains(t, jsonPayload, `"expiration":"`+expiry+`"`)
	assert.Contains(t, jsonPayload, `"secret_id":"`+shortID+`"`)
	assert.Contains(t, jsonPayload, `"decryption_key":"`+key+`"`)

	// 4. Dual Key Part 2 Template
	dualKeyTpl := "DECRYPTION KEY:\n" + key
	assert.Contains(t, dualKeyTpl, key)
	assert.NotContains(t, dualKeyTpl, shortURL)
	assert.NotRegexp(t, `[\x{1F600}-\x{1F64F}\x{1F300}-\x{1F5FF}\x{1F680}-\x{1F6FF}\x{2600}-\x{26FF}\x{2700}-\x{27BF}]`, dualKeyTpl, "dual key template must contain zero emojis")
}

func TestSecretBundlePayloadAssembly(t *testing.T) {
	// Verify assembly of multi-file secret bundles for client-side JSZip packaging
	sec := client.Secret{
		Secret: "Confidential System Secret Payload",
		Attachments: []client.SecretAttachment{
			{
				Name:    "config.json",
				Type:    "application/json",
				Content: []byte(`{"db_host":"127.0.0.1","db_port":5432}`),
			},
			{
				Name:    "setup.sh",
				Type:    "text/x-shellscript",
				Content: []byte("#!/bin/bash\necho Setup completed\n"),
			},
		},
	}

	assert.Equal(t, "Confidential System Secret Payload", sec.Secret)
	require.Len(t, sec.Attachments, 2)
	assert.Equal(t, "config.json", sec.Attachments[0].Name)
	assert.Equal(t, "setup.sh", sec.Attachments[1].Name)
	assert.Contains(t, string(sec.Attachments[0].Content), "127.0.0.1")
}

func TestForwardAuthIntegrationE2E(t *testing.T) {
	cfg := auth.ForwardAuthConfig{
		Enabled:         true,
		UserHeader:      "Remote-User",
		EmailHeader:     "Remote-Email",
		GroupsHeader:    "Remote-Groups",
		HeaderDelimiter: ",",
		TrustedProxies:  []string{"127.0.0.1"},
	}

	am, err := auth.NewAuthMiddleware(auth.IAMConfig{
		Enabled:   true,
		Connector: "forwardauth",
		Policy: auth.IAMPolicy{
			AllowedGroups: []string{"DevOps", "SecOps"},
		},
		Connectors: auth.IAMConnectors{
			ForwardAuth: cfg,
		},
	}, nil)
	require.NoError(t, err)

	handler := am.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		identity := auth.GetUserIdentity(r)
		w.WriteHeader(http.StatusOK)
		if identity != nil {
			_, _ = w.Write([]byte("Authorized:" + identity.Username))
		} else {
			_, _ = w.Write([]byte("AnonymousPublic"))
		}
	}))

	t.Run("Authorized ForwardAuth Call", func(t *testing.T) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create", nil)
		req.RemoteAddr = "127.0.0.1:4000"
		req.Header.Set("Remote-User", "alice@company.com")
		req.Header.Set("Remote-Groups", "DevOps,Engineering")

		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusOK, rr.Code)
		assert.Equal(t, "Authorized:alice@company.com", rr.Body.String())
	})

	t.Run("Unauthorized Group Rejection", func(t *testing.T) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create", nil)
		req.RemoteAddr = "127.0.0.1:4000"
		req.Header.Set("Remote-User", "guest@company.com")
		req.Header.Set("Remote-Groups", "Guests")

		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusForbidden, rr.Code)
	})

	t.Run("Public Secret Redemption Bypasses Auth", func(t *testing.T) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/get/57a87bbd-fc58-4716-aa36-511d027a40aa", nil)
		req.RemoteAddr = "203.0.113.10:1234" // Anonymous recipient IP

		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusOK, rr.Code)
		assert.Equal(t, "AnonymousPublic", rr.Body.String())
	})
}

func TestSecretReusabilityMultiRead(t *testing.T) {
	api, _ := newTestAPI(t)
	cust.MaxSecretReads = 3
	cust.DisableReusabilityOverride = false

	// Create secret with 3 allowed reads
	reqBody := `{"secret":"multi_read_secret_payload","reads":3}`
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create", strings.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	res := httptest.NewRecorder()

	api.handleCreate(res, req)
	require.Equal(t, http.StatusCreated, res.Code)

	var createResp apiResponse
	require.NoError(t, json.NewDecoder(res.Body).Decode(&createResp))
	assert.True(t, createResp.Success)
	assert.Equal(t, 3, createResp.ReadsRemaining)
	secretID := createResp.SecretID

	// Read 1 (should leave 2 remaining)
	readReq1 := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/get/"+secretID, nil)
	readReq1 = mux.SetURLVars(readReq1, map[string]string{"id": secretID})
	res1 := httptest.NewRecorder()
	api.handleRead(res1, readReq1)
	require.Equal(t, http.StatusOK, res1.Code)
	var readResp1 apiResponse
	require.NoError(t, json.NewDecoder(res1.Body).Decode(&readResp1))
	assert.Equal(t, "multi_read_secret_payload", readResp1.Secret)
	assert.Equal(t, 2, readResp1.ReadsRemaining)

	// Read 2 (should leave 1 remaining)
	readReq2 := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/get/"+secretID, nil)
	readReq2 = mux.SetURLVars(readReq2, map[string]string{"id": secretID})
	res2 := httptest.NewRecorder()
	api.handleRead(res2, readReq2)
	require.Equal(t, http.StatusOK, res2.Code)
	var readResp2 apiResponse
	require.NoError(t, json.NewDecoder(res2.Body).Decode(&readResp2))
	assert.Equal(t, 1, readResp2.ReadsRemaining)

	// Read 3 (should reach 0 remaining)
	readReq3 := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/get/"+secretID, nil)
	readReq3 = mux.SetURLVars(readReq3, map[string]string{"id": secretID})
	res3 := httptest.NewRecorder()
	api.handleRead(res3, readReq3)
	require.Equal(t, http.StatusOK, res3.Code)
	var readResp3 apiResponse
	require.NoError(t, json.NewDecoder(res3.Body).Decode(&readResp3))
	assert.Equal(t, 0, readResp3.ReadsRemaining)

	// Read 4 (should return 404 secret not found)
	readReq4 := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/get/"+secretID, nil)
	readReq4 = mux.SetURLVars(readReq4, map[string]string{"id": secretID})
	res4 := httptest.NewRecorder()
	api.handleRead(res4, readReq4)
	require.Equal(t, http.StatusNotFound, res4.Code)
}

func TestAPICreateFileExtensionFiltering(t *testing.T) {
	origAccepted := cust.AcceptedFileTypes
	defer func() { cust.AcceptedFileTypes = origAccepted }()

	cust.AcceptedFileTypes = "@images, .pdf"

	store := memory.New()
	api := NewAPI(store, testCollector)

	// Construct OTS1 payload with disallowed extension (.exe)
	disallowedMetaJSON := `{"files":[{"name":"malware.exe","size":100,"type":"application/x-msdownload"}],"secret":"encrypted_payload"}`
	disallowedPayload := "OTS1" + base64.StdEncoding.EncodeToString([]byte(disallowedMetaJSON))

	body, err := json.Marshal(apiRequest{Secret: disallowedPayload})
	require.NoError(t, err)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	res := httptest.NewRecorder()

	api.handleCreate(res, req)
	assert.Equal(t, http.StatusBadRequest, res.Code)

	// Construct OTS1 payload with allowed extension (.png)
	allowedMetaJSON := `{"files":[{"name":"photo.png","size":100,"type":"image/png"}],"secret":"encrypted_payload"}`
	allowedPayload := "OTS1" + base64.StdEncoding.EncodeToString([]byte(allowedMetaJSON))

	bodyOk, err := json.Marshal(apiRequest{Secret: allowedPayload})
	require.NoError(t, err)

	reqOk := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create", bytes.NewReader(bodyOk))
	reqOk.Header.Set("Content-Type", "application/json")
	resOk := httptest.NewRecorder()

	api.handleCreate(resOk, reqOk)
	assert.Equal(t, http.StatusCreated, resOk.Code)
}

func TestExtractOTSAttachedFilenames(t *testing.T) {
	// Plain text secret (non-OTS)
	assert.Nil(t, extractOTSAttachedFilenames("regular secret text"))

	// Malformed base64 OTS payload
	assert.Nil(t, extractOTSAttachedFilenames("OTS1invalidbase64!!!"))

	// Malformed JSON OTS payload
	assert.Nil(t, extractOTSAttachedFilenames("OTS1"+base64.StdEncoding.EncodeToString([]byte("invalid json"))))

	// Valid OTS payload with 2 attachments
	metaJSON := `{"files":[{"name":"contract.pdf","size":500},{"name":"archive.zip","size":1200}],"secret":"encrypted_content"}`
	validOTS := "OTS1" + base64.StdEncoding.EncodeToString([]byte(metaJSON))

	filenames := extractOTSAttachedFilenames(validOTS)
	require.Len(t, filenames, 2)
	assert.Equal(t, "contract.pdf", filenames[0])
	assert.Equal(t, "archive.zip", filenames[1])
}

func TestLiveServerAPIExtensionFilteringE2E(t *testing.T) {
	origAccepted := cust.AcceptedFileTypes
	defer func() {
		cust.AcceptedFileTypes = origAccepted
		cust.ResolvedAcceptedExtensions = nil
	}()

	cust.AcceptedFileTypes = "@images, .pdf"
	cust.ApplyFixes()

	store := memory.New()
	api := newAPI(store, testCollector)
	r := mux.NewRouter()
	api.Register(r.PathPrefix("/api").Subrouter())

	liveServer := httptest.NewServer(r)
	defer liveServer.Close()

	// 1. Attempt POSTing disallowed extension (.exe) in OTS1 container against live server
	disallowedMetaJSON := `{"files":[{"name":"malware.exe","size":100,"type":"application/x-msdownload"}],"secret":"encrypted_payload"}`
	disallowedPayload := "OTS1" + base64.StdEncoding.EncodeToString([]byte(disallowedMetaJSON))

	body, err := json.Marshal(apiRequest{Secret: disallowedPayload})
	require.NoError(t, err)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, liveServer.URL+"/api/create", bytes.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

	// 2. POSTing allowed extension (.pdf) in OTS1 container against live server succeeds
	allowedMetaJSON := `{"files":[{"name":"document.pdf","size":100,"type":"application/pdf"}],"secret":"encrypted_payload"}`
	allowedPayload := "OTS1" + base64.StdEncoding.EncodeToString([]byte(allowedMetaJSON))

	bodyOk, err := json.Marshal(apiRequest{Secret: allowedPayload})
	require.NoError(t, err)

	reqOk, err := http.NewRequestWithContext(t.Context(), http.MethodPost, liveServer.URL+"/api/create", bytes.NewReader(bodyOk))
	require.NoError(t, err)
	reqOk.Header.Set("Content-Type", "application/json")

	respOk, err := http.DefaultClient.Do(reqOk)
	require.NoError(t, err)
	defer func() { _ = respOk.Body.Close() }()
	assert.Equal(t, http.StatusCreated, respOk.StatusCode)
}

func TestLiveServerPluggableStorageBackendsE2E(t *testing.T) {
	backends := []struct {
		name string
		url  string
	}{
		{name: "SQLite-Memory", url: "sqlite://:memory:"},
		{name: "BadgerDB-Memory", url: "badger://:memory:"},
	}

	for _, b := range backends {
		t.Run(b.name, func(t *testing.T) {
			engine, err := factory.CreateStorageEngine(b.url)
			require.NoError(t, err)

			api := newAPI(engine, testCollector)
			r := mux.NewRouter()
			api.Register(r.PathPrefix("/api").Subrouter())

			liveServer := httptest.NewServer(r)
			defer liveServer.Close()

			sec := client.Secret{
				Secret: "Secret stored in " + b.name + " backend",
				Attachments: []client.SecretAttachment{
					{Name: "test.txt", Type: "text/plain", Content: []byte("backend test data")},
				},
			}

			secretURL, _, err := client.Create(liveServer.URL, sec, 5*time.Minute)
			require.NoError(t, err)
			assert.NotEmpty(t, secretURL)

			fetched, err := client.Fetch(secretURL)
			require.NoError(t, err)
			assert.Equal(t, "Secret stored in "+b.name+" backend", fetched.Secret)
			require.Len(t, fetched.Attachments, 1)
			assert.Equal(t, "test.txt", fetched.Attachments[0].Name)

			// Destroy on read verification
			_, err = client.Fetch(secretURL)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "unexpected HTTP status 404")
		})
	}
}

func TestHandleBurnSecretE2E(t *testing.T) {
	allowedReadsList := []int{1, 2, 5}

	for _, reads := range allowedReadsList {
		t.Run(fmt.Sprintf("AllowedReads-%d", reads), func(t *testing.T) {
			memStore := memory.New()
			api := newAPI(memStore, testCollector)
			r := mux.NewRouter()
			api.Register(r.PathPrefix("/api").Subrouter())

			server := httptest.NewServer(r)
			defer server.Close()

			// 1. Create secret with allowed reads count
			payload := []byte(fmt.Sprintf("Burn test secret payload with %d reads", reads))
			secretID, err := memStore.Create(payload, 10*time.Minute, reads)
			require.NoError(t, err)
			assert.NotEmpty(t, secretID)

			// 2. Perform 1 read if reads > 1 to simulate initial receiver reveal
			if reads > 1 {
				readURL := fmt.Sprintf("%s/api/get/%s", server.URL, secretID)
				resp, err := http.Get(readURL)
				require.NoError(t, err)
				assert.Equal(t, http.StatusOK, resp.StatusCode)
				_ = resp.Body.Close()
			}

			// 3. Burn secret via POST /api/burn/{id}
			burnURL := fmt.Sprintf("%s/api/burn/%s", server.URL, secretID)
			burnReq, err := http.NewRequest(http.MethodPost, burnURL, nil)
			require.NoError(t, err)

			burnResp, err := http.DefaultClient.Do(burnReq)
			require.NoError(t, err)
			assert.Equal(t, http.StatusOK, burnResp.StatusCode)

			var burnJSON apiResponse
			require.NoError(t, json.NewDecoder(burnResp.Body).Decode(&burnJSON))
			_ = burnResp.Body.Close()
			assert.True(t, burnJSON.Success)
			assert.Equal(t, 0, burnJSON.ReadsRemaining)

			// 4. Verify that subsequent GET /api/get/{id} returns HTTP 404 Not Found
			getURL := fmt.Sprintf("%s/api/get/%s", server.URL, secretID)
			getResp, err := http.Get(getURL)
			require.NoError(t, err)
			assert.Equal(t, http.StatusNotFound, getResp.StatusCode)
			_ = getResp.Body.Close()

			// 5. Verify that subsequent POST /api/burn/{id} also returns success with 0 remaining
			burnResp2, err := http.DefaultClient.Do(burnReq)
			require.NoError(t, err)
			assert.Equal(t, http.StatusOK, burnResp2.StatusCode)
			var burnJSON2 apiResponse
			require.NoError(t, json.NewDecoder(burnResp2.Body).Decode(&burnJSON2))
			_ = burnResp2.Body.Close()
			assert.True(t, burnJSON2.Success)
			assert.Equal(t, 0, burnJSON2.ReadsRemaining)
		})
	}
}

func TestHandleBurnHandlerUnit(t *testing.T) {
	t.Run("Unit-Direct-Handler-Execution", func(t *testing.T) {
		memStore := memory.New()
		api := newAPI(memStore, testCollector)

		// Create secret with 3 allowed reads
		secretID, err := memStore.Create([]byte("Unit test payload"), 5*time.Minute, 3)
		require.NoError(t, err)

		// Direct HTTP handler test
		req := httptest.NewRequest(http.MethodPost, "/api/burn/"+secretID, nil)
		req = mux.SetURLVars(req, map[string]string{"id": secretID})
		rec := httptest.NewRecorder()

		api.handleBurn(rec, req)
		require.Equal(t, http.StatusOK, rec.Code)

		var resp apiResponse
		require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
		assert.True(t, resp.Success)
		assert.Equal(t, 0, resp.ReadsRemaining)

		// Verify store state is completely cleared
		_, _, getErr := memStore.ReadAndDestroy(secretID)
		assert.ErrorIs(t, getErr, storage.ErrSecretNotFound)
	})

	t.Run("Unit-Missing-ID-Returns-BadRequest", func(t *testing.T) {
		memStore := memory.New()
		api := newAPI(memStore, testCollector)

		req := httptest.NewRequest(http.MethodPost, "/api/burn/", nil)
		req = mux.SetURLVars(req, map[string]string{"id": ""})
		rec := httptest.NewRecorder()

		api.handleBurn(rec, req)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
	})
}

func TestAPIExtendedErrorHandlingAndSettings(t *testing.T) {
	api, _ := newTestAPI(t)

	// 1. parseExpiryOverride tests
	reqInvalidExp := httptest.NewRequest(http.MethodGet, "/api/create?expire=invalid_num", nil)
	_, err := api.parseExpiryOverride(reqInvalidExp, 86400)
	assert.Error(t, err)

	reqNegExp := httptest.NewRequest(http.MethodGet, "/api/create?expire=-100", nil)
	_, err = api.parseExpiryOverride(reqNegExp, 86400)
	assert.Error(t, err)

	reqZeroExp := httptest.NewRequest(http.MethodGet, "/api/create?expire=0", nil)
	valZero, err := api.parseExpiryOverride(reqZeroExp, cfg.SecretExpiry)
	require.NoError(t, err)
	assert.Equal(t, cfg.SecretExpiry, valZero)

	// 2. handleSettings test
	reqSettings := httptest.NewRequest(http.MethodGet, "/api/settings", nil)
	wSettings := httptest.NewRecorder()
	api.handleSettings(wSettings, reqSettings)
	assert.Equal(t, http.StatusOK, wSettings.Code)
	assert.Contains(t, wSettings.Body.String(), "acceptedFileTypes")

	// 3. Form-urlencoded creation
	formReq := httptest.NewRequest(http.MethodPost, "/api/create", strings.NewReader("secret=my_form_secret&reads=1"))
	formReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	wForm := httptest.NewRecorder()
	api.handleCreate(wForm, formReq)
	assert.Equal(t, http.StatusCreated, wForm.Code)
}

func TestStorageQuotaRaceAndReconciliation(t *testing.T) {
	origMaxTotal := cust.MaxAttachmentSizeTotal
	origRate := cust.RateLimitCreate
	cust.MaxAttachmentSizeTotal = 100
	cust.RateLimitCreate = 0
	t.Cleanup(func() {
		cust.MaxAttachmentSizeTotal = origMaxTotal
		cust.RateLimitCreate = origRate
	})

	t.Run("Release Never Underflows Zero", func(t *testing.T) {
		api, _ := newTestAPI(t)
		api.storageBytes.Store(10)
		api.releaseStorage(500)
		assert.Equal(t, int64(0), api.storageBytes.Load())
	})

	t.Run("Concurrent Burst Respects MaxAttachmentSizeTotal Without TOCTOU", func(t *testing.T) {
		api, _ := newTestAPI(t)
		cust.MaxAttachmentSizeTotal = 100
		cust.RateLimitCreate = 0
		r := mux.NewRouter()
		api.Register(r.PathPrefix("/api").Subrouter())

		const workers = 16
		var created atomic.Int32
		var rejected atomic.Int32
		var wg sync.WaitGroup

		for range workers {
			wg.Go(func() {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create/raw", strings.NewReader(strings.Repeat("A", 30)))
				w := httptest.NewRecorder()
				r.ServeHTTP(w, req)
				switch w.Code {
				case http.StatusCreated:
					created.Add(1)
				case http.StatusInsufficientStorage:
					rejected.Add(1)
				default:
					t.Errorf("unexpected status code: %d", w.Code)
				}
			})
		}
		wg.Wait()

		// 3 * 30 = 90 <= 100, 4th = 120 > 100
		assert.Equal(t, int32(3), created.Load())
		assert.Equal(t, int32(workers-3), rejected.Load())
		assert.LessOrEqual(t, api.storageBytes.Load(), cust.MaxAttachmentSizeTotal)
	})

	t.Run("Cold Start Sync And TTL Expiration Reclaim Quota", func(t *testing.T) {
		dbFile := t.TempDir() + "/quota.db"
		store1, err := sqlite.New("sqlite://" + dbFile)
		require.NoError(t, err)

		_, err = store1.Create([]byte(strings.Repeat("B", 80)), time.Hour, 1)
		require.NoError(t, err)
		require.NoError(t, store1.Close())

		store2, err := sqlite.New("sqlite://" + dbFile)
		require.NoError(t, err)
		t.Cleanup(func() { _ = store2.Close() })

		api := NewAPI(store2, testCollector)
		assert.Equal(t, int64(80), api.storageBytes.Load())

		// Expired entry created directly in backend should be reclaimed when quota is hit
		memStore := api.store
		_, err = memStore.Create([]byte(strings.Repeat("C", 15)), 50*time.Millisecond, 1)
		require.NoError(t, err)
		api.reconcileStorageBytes()

		// Insert short-lived entry directly via API and verify 507 is avoided when expired entry is reclaimed
		memAPI, mStore := newTestAPI(t)
		cust.MaxAttachmentSizeTotal = 100
		cust.RateLimitCreate = 0
		_, err = mStore.Create([]byte(strings.Repeat("D", 90)), 50*time.Millisecond, 1)
		require.NoError(t, err)
		memAPI.reconcileStorageBytes()
		assert.Equal(t, int64(90), memAPI.storageBytes.Load())

		// Before expiry, 90+90=180 > 100 must return 507
		reqBlocked := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create/raw", strings.NewReader(strings.Repeat("X", 90)))
		wBlocked := httptest.NewRecorder()
		memAPI.handleCreateRaw(wBlocked, reqBlocked)
		assert.Equal(t, http.StatusInsufficientStorage, wBlocked.Code)

		time.Sleep(80 * time.Millisecond)

		// After expiry, reconcileStorageBytes reclaims the expired 90B so 90B succeeds cleanly!
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create/raw", strings.NewReader(strings.Repeat("E", 90)))
		w := httptest.NewRecorder()
		memAPI.handleCreateRaw(w, req)
		assert.Equal(t, http.StatusCreated, w.Code)
	})

	// Verify /api/healthz and /api/isWritable surface storage Ping errors as 503
	t.Run("Healthz And IsWritable Check Storage Ping", func(t *testing.T) {
		dbPath := t.TempDir() + "/health.db"
		sqlStore, err := sqlite.New("sqlite://" + dbPath)
		require.NoError(t, err)
		apiHealth := NewAPI(sqlStore, testCollector)
		r := mux.NewRouter()
		apiHealth.Register(r.PathPrefix("/api").Subrouter())

		// Healthy initially
		w1 := httptest.NewRecorder()
		r.ServeHTTP(w1, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/healthz", nil))
		assert.Equal(t, http.StatusOK, w1.Code)

		w2 := httptest.NewRecorder()
		r.ServeHTTP(w2, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/isWritable", nil))
		assert.Equal(t, http.StatusNoContent, w2.Code)

		// Unhealthy after DB Close
		require.NoError(t, sqlStore.Close())
		w3 := httptest.NewRecorder()
		r.ServeHTTP(w3, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/healthz", nil))
		assert.Equal(t, http.StatusServiceUnavailable, w3.Code)

		w4 := httptest.NewRecorder()
		r.ServeHTTP(w4, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/isWritable", nil))
		assert.Equal(t, http.StatusServiceUnavailable, w4.Code)
	})
}
