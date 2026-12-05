//go:build e2e

// Package main - Production Real-Life Live E2E Integration Test Suite
//
// Test Strategy Explanation:
//   - Simulates real-life production deployment scenarios end-to-end against live HTTP listeners.
//   - Exercises client SDK, dual-channel split-keys, multi-read reusability, premature burning,
//     file extension security filters, IAM ForwardAuth protection, rate limiting, and raw binary streaming.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/edsilegxrepo/ots/pkg/audit"
	"github.com/edsilegxrepo/ots/pkg/auth"
	"github.com/edsilegxrepo/ots/pkg/client"
	"github.com/edsilegxrepo/ots/pkg/metrics"
	"github.com/edsilegxrepo/ots/pkg/storage"
	"github.com/edsilegxrepo/ots/pkg/storage/factory"
	"github.com/edsilegxrepo/ots/pkg/storage/memory"
)

type (
	auditRaceStore struct {
		storage.Storage
		onCreated func()
	}

	basicAuthClient struct {
		username string
		password string
		client   *http.Client
	}

	forwardAuthHeaderClient struct {
		user   string
		email  string
		groups string
		client *http.Client
	}

	loopbackMemcachedItem struct {
		flags uint32
		cas   uint64
		data  []byte
	}

	loopbackMemcached struct {
		mu     sync.Mutex
		casSeq uint64
		items  map[string]loopbackMemcachedItem
	}
)

func (s *auditRaceStore) Create(payload []byte, expireIn time.Duration, reads int) (string, error) {
	id, err := s.Storage.Create(payload, expireIn, reads)
	if err != nil {
		return "", fmt.Errorf("delegating test create: %w", err)
	}
	if s.onCreated != nil {
		s.onCreated()
	}
	return id, nil
}

func (b *basicAuthClient) Do(req *http.Request) (*http.Response, error) {
	req.SetBasicAuth(b.username, b.password)
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("basic auth HTTP request: %w", err)
	}
	return resp, nil
}

func (f *forwardAuthHeaderClient) Do(req *http.Request) (*http.Response, error) {
	req.Header.Set("Remote-User", f.user)
	req.Header.Set("Remote-Email", f.email)
	req.Header.Set("Remote-Groups", f.groups)
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("forwardauth HTTP request: %w", err)
	}
	return resp, nil
}

func TestMasterProductionScenarioE2E(t *testing.T) {
	// 1. Setup live server infrastructure
	memStore := memory.New()
	api := NewAPI(memStore, testCollector)

	router := http.NewServeMux()
	api.MountAPI(router)

	server := httptest.NewServer(router)
	defer server.Close()

	runScenarioLifecycleAndKeys(t, server.URL)
	runScenarioSecurityAndLimits(t, server.URL)
	runScenarioConcurrency(t, server.URL)
}

func runScenarioLifecycleAndKeys(t *testing.T, serverURL string) {
	t.Helper()

	t.Run("Scenario-1-ClientSDK-FullLifecycle", func(t *testing.T) {
		s := client.Secret{
			Secret: "Production secret note content",
			Attachments: []client.SecretAttachment{{
				Name:    "report.txt",
				Type:    "text/plain",
				Content: []byte("Top secret audit report data\n"),
			}},
		}

		secretURL, expiresAt, err := client.Create(serverURL, s, time.Hour)
		require.NoError(t, err)
		assert.NotEmpty(t, secretURL)
		assert.False(t, expiresAt.IsZero())

		fetchedSecret, err := client.Fetch(secretURL)
		require.NoError(t, err)
		assert.Equal(t, s.Secret, fetchedSecret.Secret)
		require.Len(t, fetchedSecret.Attachments, 1)
		assert.Equal(t, "report.txt", fetchedSecret.Attachments[0].Name)
		assert.Equal(t, []byte("Top secret audit report data\n"), fetchedSecret.Attachments[0].Content)

		// Second fetch returns error (one-time burn)
		_, err = client.Fetch(secretURL)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "404")
	})

	t.Run("Scenario-2-DualChannel-SplitKeyDelivery", func(t *testing.T) {
		s := client.Secret{Secret: "Dual channel password drop"} //#nosec:G101 // Test fixture
		secretURL, _, err := client.Create(serverURL, s, time.Hour)
		require.NoError(t, err)

		baseURL, key, err := client.SplitSecretURL(secretURL)
		require.NoError(t, err)
		assert.NotEmpty(t, baseURL)
		assert.NotEmpty(t, key)

		// Fetching base URL alone without decryption key should fail
		_, err = client.FetchWithKey(baseURL, "")
		require.Error(t, err)

		// Fetching with correct key decrypts and burns secret
		decrypted, err := client.FetchWithKey(baseURL, key)
		require.NoError(t, err)
		assert.Equal(t, "Dual channel password drop", decrypted.Secret)
	})

	t.Run("Scenario-3-Premature-Secret-Burning", func(t *testing.T) {
		s := client.Secret{Secret: "Burn me immediately"} //#nosec:G101 // Test fixture
		secretURL, _, err := client.Create(serverURL, s, time.Hour)
		require.NoError(t, err)

		// Burn secret explicitly before recipient reads it
		err = client.Burn(secretURL)
		require.NoError(t, err)

		// Attempting to fetch burned secret returns 404
		_, err = client.Fetch(secretURL)
		require.Error(t, err)
	})

	t.Run("Scenario-4-MultiRead-Reusability", func(t *testing.T) {
		// Enable secret reusability
		origMaxReads := cust.MaxSecretReads
		cust.MaxSecretReads = 5
		defer func() { cust.MaxSecretReads = origMaxReads }()

		s := client.Secret{Secret: "Shared team credential"} //#nosec:G101 // Test fixture
		secretURL, _, err := client.CreateWithOpts(serverURL, s, client.CreateOpts{
			ExpireIn: time.Hour,
			Reads:    3,
		})
		require.NoError(t, err)

		for range 3 {
			readSec, err := client.Fetch(secretURL)
			require.NoError(t, err)
			assert.Equal(t, "Shared team credential", readSec.Secret)
		}

		// Read 4 (exceeded allowed reads) returns 404
		_, err = client.Fetch(secretURL)
		require.Error(t, err)
	})
}

func runScenarioSecurityAndLimits(t *testing.T, serverURL string) {
	t.Helper()

	t.Run("Scenario-5-FileExtension-SecurityFilter", func(t *testing.T) {
		origTypes := cust.AcceptedFileTypes
		cust.AcceptedFileTypes = "pdf,txt"
		defer func() { cust.AcceptedFileTypes = origTypes }()

		// Verify /api/settings advertises allowed file types and client SDK enforces them pre-upload
		err := client.SanityCheck(serverURL, client.Secret{
			Attachments: []client.SecretAttachment{{
				Name:    "malware.exe",
				Type:    "application/x-msdownload",
				Content: []byte("MZ"),
			}},
		})
		require.ErrorIs(t, err, client.ErrAttachmentTypeNotAllowed)
	})

	t.Run("Scenario-6-RawBinary-StreamingEndpoint", func(t *testing.T) {
		rawBlob := bytes.Repeat([]byte("RAW_BINARY_DATA_PAYLOAD_"), 100)

		// POST /api/create/raw
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, serverURL+"/api/create/raw", bytes.NewReader(rawBlob))
		require.NoError(t, err)

		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, http.StatusCreated, resp.StatusCode)

		var apiResp apiResponse
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&apiResp))
		assert.True(t, apiResp.Success)
		assert.NotEmpty(t, apiResp.SecretID)

		// GET /api/get/{id}
		getReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, serverURL+"/api/get/"+apiResp.SecretID, nil)
		require.NoError(t, err)

		getResp, err := http.DefaultClient.Do(getReq)
		require.NoError(t, err)
		defer func() { _ = getResp.Body.Close() }()
		require.Equal(t, http.StatusOK, getResp.StatusCode)

		var getAPIResp apiResponse
		require.NoError(t, json.NewDecoder(getResp.Body).Decode(&getAPIResp))
		assert.Equal(t, rawBlob, []byte(getAPIResp.Secret))
	})

	t.Run("Scenario-7-StorageCap-Boundaries", func(t *testing.T) {
		origCap := cust.MaxAttachmentSizeTotal
		cust.MaxAttachmentSizeTotal = 30 // Set 30 bytes instance storage cap
		defer func() { cust.MaxAttachmentSizeTotal = origCap }()

		// Create secret within limit (20 bytes)
		req1, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, serverURL+"/api/create", strings.NewReader(`{"secret":"12345678901234567890"}`))
		req1.Header.Set("Content-Type", "application/json")
		resp1, err := http.DefaultClient.Do(req1)
		require.NoError(t, err)
		_ = resp1.Body.Close()
		assert.Equal(t, http.StatusCreated, resp1.StatusCode)

		// Create secret exceeding cumulative storage cap (20 + 20 = 40 > 30)
		req2, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, serverURL+"/api/create", strings.NewReader(`{"secret":"12345678901234567890"}`))
		req2.Header.Set("Content-Type", "application/json")
		resp2, err := http.DefaultClient.Do(req2)
		require.NoError(t, err)
		_ = resp2.Body.Close()
		assert.Equal(t, http.StatusInsufficientStorage, resp2.StatusCode)
	})

	t.Run("Scenario-8-CustomExpiry-Overrides", func(t *testing.T) {
		// Test valid custom expiry override (?expire=3600)
		reqExp, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, serverURL+"/api/create?expire=3600", strings.NewReader(`{"secret":"custom_exp"}`))
		reqExp.Header.Set("Content-Type", "application/json")
		respExp, err := http.DefaultClient.Do(reqExp)
		require.NoError(t, err)
		_ = respExp.Body.Close()
		assert.Equal(t, http.StatusCreated, respExp.StatusCode)

		// Test disabled custom expiry override
		cust.DisableExpiryOverride = true
		defer func() { cust.DisableExpiryOverride = false }()

		reqDis, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, serverURL+"/api/create?expire=7200", strings.NewReader(`{"secret":"dis_exp"}`))
		reqDis.Header.Set("Content-Type", "application/json")
		respDis, err := http.DefaultClient.Do(reqDis)
		require.NoError(t, err)
		_ = respDis.Body.Close()
		assert.Equal(t, http.StatusBadRequest, respDis.StatusCode)
	})
}

func runScenarioConcurrency(t *testing.T, serverURL string) {
	t.Helper()

	t.Run("Scenario-9-HighConcurrency-Parallel-Traffic", func(t *testing.T) {
		const numGoroutines = 20
		errChan := make(chan error, numGoroutines)

		for i := range numGoroutines {
			go func(workerID int) {
				secPayload := client.Secret{Secret: fmt.Sprintf("parallel_secret_worker_%d", workerID)}
				secURL, _, createErr := client.Create(serverURL, secPayload, time.Hour)
				if createErr != nil {
					errChan <- createErr
					return
				}

				readSecret, fetchErr := client.Fetch(secURL)
				if fetchErr != nil {
					errChan <- fetchErr
					return
				}

				if readSecret.Secret != secPayload.Secret {
					errChan <- fmt.Errorf("worker %d mismatch: expected %q, got %q", workerID, secPayload.Secret, readSecret.Secret)
					return
				}

				errChan <- nil
			}(i)
		}

		for range numGoroutines {
			err := <-errChan
			assert.NoError(t, err)
		}
	})
}

func TestForwardAuthIAMProtectionE2E(t *testing.T) {
	memStore := memory.New()
	api := NewAPI(memStore, testCollector)

	iamCfg := auth.IAMConfig{
		Enabled:            true,
		Connector:          "forwardauth",
		ProtectedEndpoints: []string{"/api/create"},
		Policy: auth.IAMPolicy{
			DefaultPolicy: "deny",
			AllowedGroups: []string{"Engineering"},
		},
		Connectors: auth.IAMConnectors{
			ForwardAuth: auth.ForwardAuthConfig{
				Enabled:         true,
				UserHeader:      "X-Forwarded-User",
				GroupsHeader:    "X-Forwarded-Groups",
				HeaderDelimiter: ",",
				TrustedProxies:  []string{"127.0.0.1"},
			},
		},
	}

	localAuth, err := auth.NewLocalAuthenticator("")
	require.NoError(t, err)
	require.NoError(t, localAuth.AddUser(auth.UserRecord{Username: "user@company.com", Provider: "forwardauth"}))

	authMw, err := auth.NewAuthMiddleware(iamCfg, localAuth)
	require.NoError(t, err)

	muxRouter := http.NewServeMux()
	api.MountAPI(muxRouter)
	router := authMw.Handler(muxRouter)

	server := httptest.NewServer(router)
	defer server.Close()

	// 1. Unauthenticated request to protected /api/create returns 401
	reqUnauth, err := http.NewRequestWithContext(context.Background(), http.MethodPost, server.URL+"/api/create", strings.NewReader(`{"secret":"test"}`))
	require.NoError(t, err)
	reqUnauth.Header.Set("Content-Type", "application/json")
	respUnauth, err := http.DefaultClient.Do(reqUnauth)
	require.NoError(t, err)
	_ = respUnauth.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, respUnauth.StatusCode)

	// 2. Unauthorized group (Sales) returns 403
	reqForbidden, err := http.NewRequestWithContext(context.Background(), http.MethodPost, server.URL+"/api/create", strings.NewReader(`{"secret":"test"}`))
	require.NoError(t, err)
	reqForbidden.Header.Set("Content-Type", "application/json")
	reqForbidden.Header.Set("X-Forwarded-User", "user@company.com")
	reqForbidden.Header.Set("X-Forwarded-Groups", "Sales")
	respForbidden, err := http.DefaultClient.Do(reqForbidden)
	require.NoError(t, err)
	_ = respForbidden.Body.Close()
	assert.Equal(t, http.StatusForbidden, respForbidden.StatusCode)

	// 3. Authorized group (Engineering) passes through
	reqAuthorized, err := http.NewRequestWithContext(context.Background(), http.MethodPost, server.URL+"/api/create", strings.NewReader(`{"secret":"test"}`))
	require.NoError(t, err)
	reqAuthorized.Header.Set("Content-Type", "application/json")
	reqAuthorized.Header.Set("X-Forwarded-User", "user@company.com")
	reqAuthorized.Header.Set("X-Forwarded-Groups", "Engineering")
	respAuthorized, err := http.DefaultClient.Do(reqAuthorized)
	require.NoError(t, err)
	_ = respAuthorized.Body.Close()
	assert.Equal(t, http.StatusCreated, respAuthorized.StatusCode)
}

func TestLocalAuthIAMProtectionE2E(t *testing.T) {
	memStore := memory.New()
	api := NewAPI(memStore, testCollector)

	tmpDir := t.TempDir()
	usersFile := filepath.Join(tmpDir, "users.yaml")

	passHash, err := auth.HashPassword("SuperSecret123!")
	require.NoError(t, err)

	localAuth, err := auth.NewLocalAuthenticator(usersFile)
	require.NoError(t, err)

	err = localAuth.AddUser(auth.UserRecord{
		Username: "bob",
		Hash:     passHash,
		Email:    "bob@company.com",
		Groups:   []string{"OTS-Creators"},
	})
	require.NoError(t, err)

	iamCfg := auth.IAMConfig{
		Enabled:            true,
		Connector:          "local",
		ProtectedEndpoints: []string{"/api/create"},
		Policy: auth.IAMPolicy{
			DefaultPolicy: "deny",
			AllowedGroups: []string{"OTS-Creators"},
		},
	}

	authMw, err := auth.NewAuthMiddleware(iamCfg, localAuth)
	require.NoError(t, err)

	muxRouter := http.NewServeMux()
	api.MountAPI(muxRouter)
	router := authMw.Handler(muxRouter)

	server := httptest.NewServer(router)
	defer server.Close()

	// 1. Unauthenticated request to /api/create returns 401 Unauthorized
	reqUnauth, err := http.NewRequestWithContext(context.Background(), http.MethodPost, server.URL+"/api/create", strings.NewReader(`{"secret":"test"}`))
	require.NoError(t, err)
	reqUnauth.Header.Set("Content-Type", "application/json")
	respUnauth, err := http.DefaultClient.Do(reqUnauth)
	require.NoError(t, err)
	_ = respUnauth.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, respUnauth.StatusCode)
	assert.Equal(t, `Basic realm="OTS Authentication Required"`, respUnauth.Header.Get("WWW-Authenticate"))

	// 2. Unauthenticated request to /api/create/raw returns 401 Unauthorized
	reqRawUnauth, err := http.NewRequestWithContext(context.Background(), http.MethodPost, server.URL+"/api/create/raw", strings.NewReader(`raw_data`))
	require.NoError(t, err)
	respRawUnauth, err := http.DefaultClient.Do(reqRawUnauth)
	require.NoError(t, err)
	_ = respRawUnauth.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, respRawUnauth.StatusCode)

	// 3. Invalid HTTP Basic credentials return 401 Unauthorized
	reqInvalid, err := http.NewRequestWithContext(context.Background(), http.MethodPost, server.URL+"/api/create", strings.NewReader(`{"secret":"test"}`))
	require.NoError(t, err)
	reqInvalid.SetBasicAuth("bob", "WrongPassword!")
	respInvalid, err := http.DefaultClient.Do(reqInvalid)
	require.NoError(t, err)
	_ = respInvalid.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, respInvalid.StatusCode)

	// 3b. Valid credentials for user in unauthorized group (Guests) return 403 Forbidden
	err = localAuth.AddUser(auth.UserRecord{
		Username: "charlie",
		Hash:     passHash,
		Email:    "charlie@company.com",
		Groups:   []string{"Guests"},
	})
	require.NoError(t, err)

	reqForbidden, err := http.NewRequestWithContext(context.Background(), http.MethodPost, server.URL+"/api/create", strings.NewReader(`{"secret":"test"}`))
	require.NoError(t, err)
	reqForbidden.SetBasicAuth("charlie", "SuperSecret123!")
	respForbidden, err := http.DefaultClient.Do(reqForbidden)
	require.NoError(t, err)
	_ = respForbidden.Body.Close()
	assert.Equal(t, http.StatusForbidden, respForbidden.StatusCode)

	// 4. Valid HTTP Basic credentials allow creation via Client SDK (201 Created)
	origClient := client.HTTPClient
	defer func() { client.HTTPClient = origClient }()

	client.HTTPClient = &basicAuthClient{
		username: "bob",
		password: "SuperSecret123!",
		client:   http.DefaultClient,
	}

	secretURL, _, err := client.Create(server.URL, client.Secret{Secret: "Authenticated Local User Secret"}, time.Hour)
	require.NoError(t, err)
	assert.NotEmpty(t, secretURL)

	// 5. Redemption endpoint (GET /api/get/:id) remains public & unauthenticated
	client.HTTPClient = http.DefaultClient
	fetchedSecret, err := client.Fetch(secretURL)
	require.NoError(t, err)
	assert.Equal(t, "Authenticated Local User Secret", fetchedSecret.Secret)
}

func serveStoreHTTP(t *testing.T, store storage.Storage) (string, func()) {
	t.Helper()
	api := NewAPI(store, testCollector)
	router := http.NewServeMux()
	api.MountAPI(router)
	srv := httptest.NewServer(router)
	return srv.URL, func() {
		srv.Close()
		_ = api.Close()
	}
}

func closeStoreIfNeeded(store storage.Storage) {
	if cl, ok := store.(io.Closer); ok {
		_ = cl.Close()
	}
}

func startLoopbackMemcached(t *testing.T) string {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	mc := &loopbackMemcached{items: make(map[string]loopbackMemcachedItem)}
	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go mc.serveConn(conn)
		}
	}()

	return ln.Addr().String()
}

func (m *loopbackMemcached) dispatch(c net.Conn, r *bufio.Reader, parts []string) bool {
	switch parts[0] {
	case "version":
		_, _ = io.WriteString(c, "VERSION 1.6-mock\r\n")
	case "quit":
		return false
	case "set", "cas":
		return m.handleSetOrCAS(c, r, parts)
	case "get", "gets":
		m.handleGet(c, parts)
	case "delete":
		m.handleDelete(c, parts)
	default:
		_, _ = io.WriteString(c, "ERROR\r\n")
	}
	return true
}

func (m *loopbackMemcached) handleDelete(c net.Conn, parts []string) {
	if len(parts) >= 2 {
		m.mu.Lock()
		_, ok := m.items[parts[1]]
		delete(m.items, parts[1])
		m.mu.Unlock()
		if ok {
			_, _ = io.WriteString(c, "DELETED\r\n")
			return
		}
	}
	_, _ = io.WriteString(c, "NOT_FOUND\r\n")
}

func (m *loopbackMemcached) handleGet(c net.Conn, parts []string) {
	withCAS := parts[0] == "gets"
	m.mu.Lock()
	for _, k := range parts[1:] {
		if it, ok := m.items[k]; ok {
			if withCAS {
				_, _ = fmt.Fprintf(c, "VALUE %s %d %d %d\r\n", k, it.flags, len(it.data), it.cas)
			} else {
				_, _ = fmt.Fprintf(c, "VALUE %s %d %d\r\n", k, it.flags, len(it.data))
			}
			_, _ = c.Write(it.data)
			_, _ = io.WriteString(c, "\r\n")
		}
	}
	m.mu.Unlock()
	_, _ = io.WriteString(c, "END\r\n")
}

func (m *loopbackMemcached) handleSetOrCAS(c net.Conn, r *bufio.Reader, parts []string) bool {
	if len(parts) < 5 {
		_, _ = io.WriteString(c, "CLIENT_ERROR bad command\r\n")
		return false
	}
	flagsVal, _ := strconv.ParseUint(parts[2], 10, 32)
	nBytes, _ := strconv.Atoi(parts[4])
	buf := make([]byte, nBytes+2)
	if _, err := io.ReadFull(r, buf); err != nil {
		return false
	}
	data := append([]byte(nil), buf[:nBytes]...)

	m.mu.Lock()
	defer m.mu.Unlock()
	if parts[0] == "cas" && len(parts) >= 6 {
		wantCAS, _ := strconv.ParseUint(parts[5], 10, 64)
		cur, ok := m.items[parts[1]]
		if !ok {
			_, _ = io.WriteString(c, "NOT_FOUND\r\n")
			return true
		}
		if cur.cas != wantCAS {
			_, _ = io.WriteString(c, "EXISTS\r\n")
			return true
		}
	}
	m.casSeq++
	m.items[parts[1]] = loopbackMemcachedItem{flags: uint32(flagsVal), cas: m.casSeq, data: data}
	_, _ = io.WriteString(c, "STORED\r\n")
	return true
}

func (m *loopbackMemcached) serveConn(c net.Conn) {
	defer func() { _ = c.Close() }()
	r := bufio.NewReader(c)
	for {
		line, readErr := r.ReadString('\n')
		if readErr != nil {
			return
		}
		parts := strings.Fields(strings.TrimSpace(line))
		if len(parts) == 0 {
			continue
		}
		if !m.dispatch(c, r, parts) {
			return
		}
	}
}

func TestAllFiveStorageBackendsLiveE2E(t *testing.T) {
	mr := miniredis.RunT(t)
	mcAddr := startLoopbackMemcached(t)

	statelessBackends := []struct {
		name string
		url  string
	}{
		{name: "1-Memory", url: "memory://"},
		{name: "2-Redis-Miniredis-Lua", url: "redis://" + mr.Addr() + "/0"},
		{name: "3-Memcached-Loopback", url: "memcached://" + mcAddr},
	}

	for _, b := range statelessBackends {
		t.Run(b.name, func(t *testing.T) {
			store, err := factory.CreateStorageEngine(b.url)
			require.NoError(t, err)
			defer closeStoreIfNeeded(store)

			srvURL, stop := serveStoreHTTP(t, store)
			defer stop()

			s := client.Secret{
				Secret: "Payload stored in " + b.name,
				Attachments: []client.SecretAttachment{{
					Name:    "attachment.txt",
					Type:    "text/plain",
					Content: []byte("backend attachment content"),
				}},
			}

			secretURL, _, err := client.Create(srvURL, s, time.Hour)
			require.NoError(t, err)

			fetched, err := client.Fetch(secretURL)
			require.NoError(t, err)
			assert.Equal(t, "Payload stored in "+b.name, fetched.Secret)
			require.Len(t, fetched.Attachments, 1)
			assert.Equal(t, "attachment.txt", fetched.Attachments[0].Name)

			_, err = client.Fetch(secretURL)
			assert.Error(t, err)
		})
	}

	diskBackends := []struct {
		name string
		url  string
	}{
		{name: "4-SQLite-Disk-Restart", url: "sqlite://" + filepath.Join(t.TempDir(), "ots.db")},
		{name: "5-BadgerDB-Disk-Restart", url: "badger://" + filepath.Join(t.TempDir(), "badger")},
	}

	for _, b := range diskBackends {
		t.Run(b.name, func(t *testing.T) {
			s1, err := factory.CreateStorageEngine(b.url)
			require.NoError(t, err)
			srv1URL, stop1 := serveStoreHTTP(t, s1)

			secretURL, _, err := client.Create(srv1URL, client.Secret{Secret: "Restart-persisted-" + b.name}, time.Hour)
			require.NoError(t, err)
			stop1()
			closeStoreIfNeeded(s1)

			// Reopen disk backend in fresh APIServer and rewrite host:port while keeping secret #fragment
			s2, err := factory.CreateStorageEngine(b.url)
			require.NoError(t, err)
			defer closeStoreIfNeeded(s2)
			srv2URL, stop2 := serveStoreHTTP(t, s2)
			defer stop2()

			parsedOld, err := url.Parse(secretURL)
			require.NoError(t, err)
			parsedNew, err := url.Parse(srv2URL)
			require.NoError(t, err)
			parsedOld.Scheme = parsedNew.Scheme
			parsedOld.Host = parsedNew.Host

			fetched, err := client.Fetch(parsedOld.String())
			require.NoError(t, err)
			assert.Equal(t, "Restart-persisted-"+b.name, fetched.Secret)

			_, err = client.Fetch(parsedOld.String())
			assert.Error(t, err)
		})
	}
}

func TestAutheliaContainerLiveE2E(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping live Authelia container test in short mode")
	}
	autheliaURL := requireLiveAutheliaContainer(t)

	// Assert real Authelia container rejects unauthenticated verify & bad password with 401
	respVerifyUnauth := mustDoRequest(t, http.MethodGet, autheliaURL+"/api/verify", nil, nil)
	_ = respVerifyUnauth.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, respVerifyUnauth.StatusCode)

	respLoginFail := mustDoRequest(t, http.MethodPost, autheliaURL+"/api/firstfactor", map[string]string{
		"Content-Type": "application/json",
	}, strings.NewReader(`{"username":"john","password":"wrongpassword"}`))
	_ = respLoginFail.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, respLoginFail.StatusCode)

	verifyAutheliaForwardAuthRouter(t)
}

func requireLiveAutheliaContainer(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		if _, err := exec.LookPath("wsl.exe"); err != nil {
			t.Skip("wsl.exe not found on Windows host; skipping Authelia container test")
		}
	} else if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker binary not found on Linux host; skipping Authelia container test")
	}

	autheliaURL := "http://127.0.0.1:9091"
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, autheliaURL+"/api/health", nil)
	if err != nil {
		t.Skip("Invalid Authelia URL")
	}
	respHealth, err := http.DefaultClient.Do(req)
	if err != nil || respHealth.StatusCode != http.StatusOK {
		t.Skip("Live Authelia container on port 9091 not reachable; skipping container assertion")
	}
	_ = respHealth.Body.Close()
	return autheliaURL
}

func verifyAutheliaForwardAuthRouter(t *testing.T) {
	t.Helper()
	memStore := memory.New()
	api := NewAPI(memStore, testCollector)

	iamCfg := auth.IAMConfig{
		Enabled:            true,
		Connector:          "forwardauth",
		ProtectedEndpoints: []string{"/api/create", "/api/create/raw"},
		Policy: auth.IAMPolicy{
			DefaultPolicy: "deny",
			AllowedGroups: []string{"Engineering", "OTS-Creators"},
		},
		Connectors: auth.IAMConnectors{
			ForwardAuth: auth.ForwardAuthConfig{
				Enabled:         true,
				UserHeader:      "Remote-User",
				EmailHeader:     "Remote-Email",
				GroupsHeader:    "Remote-Groups",
				HeaderDelimiter: ",",
				TrustedProxies:  []string{"127.0.0.1", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
			},
		},
	}

	localAuth, err := auth.NewLocalAuthenticator("")
	require.NoError(t, err)
	require.NoError(t, localAuth.AddUser(auth.UserRecord{Username: "john@example.com", Provider: "forwardauth"}))
	require.NoError(t, localAuth.AddUser(auth.UserRecord{Username: "guest@example.com", Provider: "forwardauth"}))

	authMw, err := auth.NewAuthMiddleware(iamCfg, localAuth)
	require.NoError(t, err)

	muxRouter := http.NewServeMux()
	api.MountAPI(muxRouter)
	router := authMw.Handler(muxRouter)

	server := httptest.NewServer(router)
	defer server.Close()

	respUnauth := mustDoRequest(t, http.MethodPost, server.URL+"/api/create", nil, strings.NewReader(`{"secret":"test"}`))
	_ = respUnauth.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, respUnauth.StatusCode)

	origClient := client.HTTPClient
	defer func() { client.HTTPClient = origClient }()

	client.HTTPClient = &forwardAuthHeaderClient{
		user:   "john@example.com",
		email:  "john@example.com",
		groups: "Engineering,OTS-Creators",
		client: http.DefaultClient,
	}

	secretURL, _, err := client.Create(server.URL, client.Secret{Secret: "Authelia Container Session Secret"}, time.Hour)
	require.NoError(t, err)
	assert.NotEmpty(t, secretURL)

	respForbidden := mustDoRequest(t, http.MethodPost, server.URL+"/api/create", map[string]string{
		"Content-Type":  "application/json",
		"Remote-User":   "guest@example.com",
		"Remote-Groups": "Guests",
	}, strings.NewReader(`{"secret":"test"}`))
	_ = respForbidden.Body.Close()
	assert.Equal(t, http.StatusForbidden, respForbidden.StatusCode)

	client.HTTPClient = http.DefaultClient
	fetchedSecret, err := client.Fetch(secretURL)
	require.NoError(t, err)
	assert.Equal(t, "Authelia Container Session Secret", fetchedSecret.Secret)
}

func TestFullRouterSecurityAndEdgeCasesE2E(t *testing.T) {
	origCust := cust
	origCfg := cfg
	origAssets := assets
	origIndexTpl := indexTpl
	t.Cleanup(func() {
		cust = origCust
		cfg = origCfg
		assets = origAssets
		indexTpl = origIndexTpl
	})

	_ = mime.AddExtensionType(".woff2", "font/woff2")

	frontendFS, err := fs.Sub(embeddedAssets, "frontend")
	require.NoError(t, err)
	assets = fsStack{frontendFS}

	tplSrc, err := assets.ReadFile("index.html")
	require.NoError(t, err)
	indexTpl, err = template.New("index.html").Funcs(tplFuncs).Parse(string(tplSrc))
	require.NoError(t, err)

	cust.RateLimitCreate = 3
	cust.MaxSecretSize = 64 * 1024
	cust.MaxSecretReads = 5
	cust.DisableReusabilityOverride = false
	cust.TrustedProxies = nil
	cust.MetricsAllowedSubnets = []string{"10.10.0.0/16"}
	cust.ApplyFixes()

	memStore := memory.New()
	api := NewAPI(memStore, testCollector)
	defer func() { _ = api.Close() }()

	hdl, exitCode, err := setupHTTPHandler(api)
	require.NoError(t, err)
	require.Equal(t, ExitSuccess, exitCode)

	srv := httptest.NewServer(hdl)
	defer srv.Close()

	runFullRouterHeaderAndXFFChecks(t, api, srv.URL)
	runFullRouterPayloadChecks(t, srv.URL)
}

func runFullRouterHeaderAndXFFChecks(t *testing.T, api *APIServer, baseURL string) {
	t.Helper()

	t.Run("SecurityAndAssetHeaders", func(t *testing.T) {
		respIdx := mustDoRequest(t, http.MethodGet, baseURL+"/", nil, nil)
		defer func() { _ = respIdx.Body.Close() }()
		assert.Equal(t, http.StatusOK, respIdx.StatusCode)
		assert.Contains(t, respIdx.Header.Get("Content-Type"), "text/html")
		assert.Equal(t, "nosniff", respIdx.Header.Get("X-Content-Type-Options"))
		assert.Equal(t, "DENY", respIdx.Header.Get("X-Frame-Options"))
		assert.Equal(t, "no-referrer", respIdx.Header.Get("Referrer-Policy"))
		csp := respIdx.Header.Get("Content-Security-Policy")
		assert.Contains(t, csp, "script-src")
		assert.Contains(t, csp, "nonce-")

		respFont := mustDoRequest(t, http.MethodGet, baseURL+"/fa-solid-900.woff2", nil, nil)
		defer func() { _ = respFont.Body.Close() }()
		assert.Equal(t, http.StatusOK, respFont.StatusCode)
		assert.Equal(t, "font/woff2", respFont.Header.Get("Content-Type"))
		assert.Equal(t, "nosniff", respFont.Header.Get("X-Content-Type-Options"))

		respMetrics := mustDoRequest(t, http.MethodGet, baseURL+"/metrics", nil, nil)
		defer func() { _ = respMetrics.Body.Close() }()
		assert.Equal(t, http.StatusForbidden, respMetrics.StatusCode)

		respCross := mustDoRequest(t, http.MethodPost, baseURL+"/api/create", map[string]string{
			"Content-Type":   "application/json",
			"Sec-Fetch-Site": "cross-site",
		}, strings.NewReader(`{"secret":"csrf-blocked"}`))
		defer func() { _ = respCross.Body.Close() }()
		assert.Equal(t, http.StatusForbidden, respCross.StatusCode)
	})

	t.Run("DefaultXFFAntiSpoofingAndRateLimit429", func(t *testing.T) {
		for i := range 3 {
			resp := mustDoRequest(t, http.MethodPost, baseURL+"/api/create", map[string]string{
				"Content-Type":    "application/json",
				"X-Forwarded-For": fmt.Sprintf("198.51.100.%d", i+1),
			}, strings.NewReader(`{"secret":"rate-ok"}`))
			_ = resp.Body.Close()
			assert.Equal(t, http.StatusCreated, resp.StatusCode)
		}

		resp429 := mustDoRequest(t, http.MethodPost, baseURL+"/api/create", map[string]string{
			"Content-Type":    "application/json",
			"X-Forwarded-For": "198.51.100.99",
		}, strings.NewReader(`{"secret":"rate-blocked"}`))
		defer func() { _ = resp429.Body.Close() }()
		assert.Equal(t, http.StatusTooManyRequests, resp429.StatusCode)
	})

	// Swap rate limiter for remaining subtests with TrustedProxies enabled for loopback
	api.rateLimiter.Close()
	api.rateLimiter = newIPRateLimiter(10, time.Minute)
	cust.TrustedProxies = []string{"127.0.0.1"}
	cust.ApplyFixes()
}

func runFullRouterPayloadChecks(t *testing.T, baseURL string) {
	t.Helper()

	t.Run("MaxBytesReader413", func(t *testing.T) {
		oversize := strings.Repeat("A", int(cust.MaxSecretSize)+(1<<20)+128)
		body := `{"secret":"` + oversize + `"}`
		resp := mustDoRequest(t, http.MethodPost, baseURL+"/api/create", map[string]string{
			"Content-Type": "application/json",
		}, strings.NewReader(body))
		defer func() { _ = resp.Body.Close() }()
		assert.Equal(t, http.StatusRequestEntityTooLarge, resp.StatusCode)
	})

	t.Run("RawNonUTF8BinaryBase64AndOctetStream", func(t *testing.T) {
		rawBytes := []byte{0x00, 0xff, 0xfe, 0x80, 'O', 'T', 'S', 0x01, 0x99}

		postRaw := func() string {
			resp := mustDoRequest(t, http.MethodPost, baseURL+"/api/create/raw", map[string]string{
				"Content-Type": "application/octet-stream",
			}, bytes.NewReader(rawBytes))
			defer func() { _ = resp.Body.Close() }()
			require.Equal(t, http.StatusCreated, resp.StatusCode)
			var out apiResponse
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
			require.NotEmpty(t, out.SecretID)
			return out.SecretID
		}

		id1 := postRaw()
		respJSON := mustDoRequest(t, http.MethodGet, baseURL+"/api/get/"+id1, nil, nil)
		defer func() { _ = respJSON.Body.Close() }()
		require.Equal(t, http.StatusOK, respJSON.StatusCode)
		var outJSON apiResponse
		require.NoError(t, json.NewDecoder(respJSON.Body).Decode(&outJSON))
		assert.Equal(t, "base64", outJSON.SecretEncoding)
		decoded, decErr := base64.StdEncoding.DecodeString(outJSON.Secret)
		require.NoError(t, decErr)
		assert.Equal(t, rawBytes, decoded)

		id2 := postRaw()
		respBin := mustDoRequest(t, http.MethodGet, baseURL+"/api/get/"+id2, map[string]string{
			"Accept": "application/octet-stream",
		}, nil)
		defer func() { _ = respBin.Body.Close() }()
		require.Equal(t, http.StatusOK, respBin.StatusCode)
		assert.Equal(t, "application/octet-stream", respBin.Header.Get("Content-Type"))
		assert.Equal(t, "0", respBin.Header.Get("X-Reads-Remaining"))
		gotBytes, readErr := io.ReadAll(respBin.Body)
		require.NoError(t, readErr)
		assert.Equal(t, rawBytes, gotBytes)
	})

	t.Run("FormUrlencodedCreateAndValidation", func(t *testing.T) {
		form := url.Values{
			"secret": {"form-encoded-secret"},
			"reads":  {"2"},
		}
		resp := mustDoRequest(t, http.MethodPost, baseURL+"/api/create", map[string]string{
			"Content-Type": "application/x-www-form-urlencoded",
		}, strings.NewReader(form.Encode()))
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, http.StatusCreated, resp.StatusCode)
		var out apiResponse
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
		assert.Equal(t, 2, out.ReadsRemaining)

		for _, wantRemaining := range []int{1, 0} {
			r := mustDoRequest(t, http.MethodGet, baseURL+"/api/get/"+out.SecretID, nil, nil)
			var readOut apiResponse
			require.NoError(t, json.NewDecoder(r.Body).Decode(&readOut))
			_ = r.Body.Close()
			assert.Equal(t, "form-encoded-secret", readOut.Secret)
			assert.Equal(t, wantRemaining, readOut.ReadsRemaining)
		}

		for _, badReads := range []string{"0", "abc"} {
			badForm := url.Values{"secret": {"x"}, "reads": {badReads}}
			badResp := mustDoRequest(t, http.MethodPost, baseURL+"/api/create", map[string]string{
				"Content-Type": "application/x-www-form-urlencoded",
			}, strings.NewReader(badForm.Encode()))
			_ = badResp.Body.Close()
			assert.Equal(t, http.StatusBadRequest, badResp.StatusCode)
		}
	})
}

func mustDoRequest(t *testing.T, method, targetURL string, headers map[string]string, body io.Reader) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, targetURL, body)
	require.NoError(t, err)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	return resp
}

func TestAuthSecurityRegressionFullRouterE2E(t *testing.T) {
	origCust := cust
	origCfg := cfg
	origAssets := assets
	origIndexTpl := indexTpl
	t.Cleanup(func() {
		cust = origCust
		cfg = origCfg
		assets = origAssets
		indexTpl = origIndexTpl
	})

	frontendFS, err := fs.Sub(embeddedAssets, "frontend")
	require.NoError(t, err)
	assets = fsStack{frontendFS}

	cust.RateLimitCreate = 100
	cust.ApplyFixes()

	tmpDir := t.TempDir()
	iamLocal := writeRegressionLocalIAMConfig(t, tmpDir)
	cfg.IAMConfigFile = iamLocal

	memStore := memory.New()
	api := NewAPI(memStore, testCollector)
	defer func() { _ = api.Close() }()

	verifyRegressionLocalBasicAuth(t, api)
	verifyRegressionForwardAuthSpoof(t, api, tmpDir)
}

func writeRegressionLocalIAMConfig(t *testing.T, tmpDir string) string {
	t.Helper()
	validHash, err := auth.HashPassword("ValidPass123!")
	require.NoError(t, err)

	usersFile := filepath.Join(tmpDir, "users.yaml")
	la, err := auth.NewLocalAuthenticator(usersFile)
	require.NoError(t, err)
	require.NoError(t, la.AddUser(auth.UserRecord{Username: "alice", Provider: "local", Hash: validHash, Groups: []string{"OTS-Creators"}}))
	require.NoError(t, la.AddUser(auth.UserRecord{Username: "disabled_u", Provider: "local", Hash: validHash, Groups: []string{"OTS-Creators"}, Disabled: true}))
	require.NoError(t, la.AddUser(auth.UserRecord{Username: "empty_u", Provider: "local", Hash: "", Groups: []string{"OTS-Creators"}}))
	require.NoError(t, la.AddUser(auth.UserRecord{Username: "fwd_u", Provider: "forwardauth", Hash: "", Groups: []string{"OTS-Creators"}}))
	require.NoError(t, la.AddUser(auth.UserRecord{Username: "guest_u", Provider: "local", Hash: validHash, Groups: []string{"Guests"}}))
	require.NoError(t, la.SaveUsers())

	iamLocal := filepath.Join(tmpDir, "iam-local.yaml")
	require.NoError(t, os.WriteFile(iamLocal, fmt.Appendf(nil, `
enabled: true
connector: "local"
usersFilePath: %q
protectedEndpoints: ["/api/create", "/api/burn", "/api/isWritable"]
policy:
  defaultPolicy: "deny"
  allowedGroups: ["OTS-Creators"]
`, usersFile), 0o600))
	return iamLocal
}

func verifyRegressionLocalBasicAuth(t *testing.T, api *APIServer) {
	t.Helper()
	hdl, exitCode, err := setupHTTPHandler(api)
	require.NoError(t, err)
	require.Equal(t, ExitSuccess, exitCode)

	srv := httptest.NewServer(hdl)
	defer srv.Close()

	doBasic := func(method, path, user, pass, body string) int {
		req, reqErr := http.NewRequestWithContext(t.Context(), method, srv.URL+path, strings.NewReader(body))
		require.NoError(t, reqErr)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if user != "" {
			req.SetBasicAuth(user, pass)
		}
		resp, doErr := http.DefaultClient.Do(req)
		require.NoError(t, doErr)
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	assert.Equal(t, http.StatusUnauthorized, doBasic(http.MethodPost, "/api/create", "", "", `{"secret":"s"}`))
	assert.Equal(t, http.StatusUnauthorized, doBasic(http.MethodPost, "/api/create", "disabled_u", "ValidPass123!", `{"secret":"s"}`))
	assert.Equal(t, http.StatusUnauthorized, doBasic(http.MethodPost, "/api/create", "empty_u", "anything", `{"secret":"s"}`))
	assert.Equal(t, http.StatusUnauthorized, doBasic(http.MethodPost, "/api/create", "fwd_u", "ValidPass123!", `{"secret":"s"}`))
	assert.Equal(t, http.StatusForbidden, doBasic(http.MethodPost, "/api/create", "guest_u", "ValidPass123!", `{"secret":"s"}`))

	assert.Equal(t, http.StatusUnauthorized, doBasic(http.MethodGet, "/api/isWritable", "", "", ""))
	assert.Equal(t, http.StatusForbidden, doBasic(http.MethodGet, "/api/isWritable", "guest_u", "ValidPass123!", ""))
	assert.Equal(t, http.StatusNoContent, doBasic(http.MethodGet, "/api/isWritable", "alice", "ValidPass123!", ""))

	assert.Equal(t, http.StatusUnauthorized, doBasic(http.MethodPost, "/api/burn/nonexistent-id", "", "", ""))
	assert.Equal(t, http.StatusForbidden, doBasic(http.MethodPost, "/api/burn/nonexistent-id", "guest_u", "ValidPass123!", ""))
	assert.Equal(t, http.StatusOK, doBasic(http.MethodPost, "/api/burn/nonexistent-id", "alice", "ValidPass123!", ""))
}

func verifyRegressionForwardAuthSpoof(t *testing.T, api *APIServer, tmpDir string) {
	t.Helper()
	fwdUsers := filepath.Join(tmpDir, "fwd-users.yaml")
	require.NoError(t, os.WriteFile(fwdUsers, []byte("users:\n  - username: alice\n    provider: forwardauth\n"), 0o600))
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
    trustedProxies: ["192.0.2.1"]
policy:
  defaultPolicy: "deny"
  allowedGroups: ["OTS-Creators"]
`, fwdUsers), 0o600))

	cfg.IAMConfigFile = iamFwd
	fwdHdl, fwdExit, err := setupHTTPHandler(api)
	require.NoError(t, err)
	require.Equal(t, ExitSuccess, fwdExit)

	fwdSrv := httptest.NewServer(fwdHdl)
	defer fwdSrv.Close()

	respSpoof := mustDoRequest(t, http.MethodPost, fwdSrv.URL+"/api/create", map[string]string{
		"Content-Type":  "application/json",
		"Remote-User":   "alice",
		"Remote-Groups": "OTS-Creators",
	}, strings.NewReader(`{"secret":"spoof"}`))
	_ = respSpoof.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, respSpoof.StatusCode)
}

func TestPhase7AuditPipelineE2E(t *testing.T) {
	tmpDir := t.TempDir()
	auditPath := filepath.Join(tmpDir, "audit.ndjson")
	usersFile := filepath.Join(tmpDir, "users.yaml")
	iamFile := filepath.Join(tmpDir, "iam.yaml")

	aliceHash, err := auth.HashPassword("ValidPass123!")
	require.NoError(t, err)
	guestHash, err := auth.HashPassword("ValidPass123!")
	require.NoError(t, err)

	require.NoError(t, os.WriteFile(usersFile, []byte(fmt.Sprintf(`users:
  - username: alice
    provider: local
    groups: ["OTS-Creators"]
    hash: %q
  - username: guest_u
    provider: local
    groups: ["Guests"]
    hash: %q
`, aliceHash, guestHash)), 0o600))

	require.NoError(t, os.WriteFile(iamFile, []byte(fmt.Sprintf(`enabled: true
connector: "local"
usersFilePath: %q
protectedEndpoints: ["/api/create", "/api/create/raw", "/api/burn"]
policy:
  defaultPolicy: "deny"
  allowedGroups: ["OTS-Creators"]
`, usersFile)), 0o600))

	prevIAM := cfg.IAMConfigFile
	prevListen := cfg.Listen
	cfg.IAMConfigFile = iamFile
	cfg.Listen = "127.0.0.1:0"
	defer func() {
		cfg.IAMConfigFile = prevIAM
		cfg.Listen = prevListen
	}()

	cust.MetricsAllowedSubnets = []string{"127.0.0.1/32"}
	cust.ApplyFixes()

	store := memory.New()
	defer func() { _ = store.(io.Closer).Close() }()
	collector := metrics.New()
	auditLog, err := audit.New(audit.Config{
		LogPath:    auditPath,
		BufferSize: 128,
		OnDrop:     collector.CountAuditEventDropped,
	})
	require.NoError(t, err)

	api := NewAPI(store, collector)
	api.SetAuditLogger(auditLog)
	defer func() { _ = api.Close() }()

	hdl, exitCode, err := setupHTTPHandler(api)
	require.NoError(t, err)
	require.Equal(t, ExitSuccess, exitCode)

	srv := httptest.NewServer(hdl)
	defer srv.Close()

	verifyPhase7AuditLifecycle(t, srv.URL, collector, auditLog, auditPath)
}

func verifyPhase7AuditLifecycle(t *testing.T, baseURL string, collector *metrics.Collector, auditLog *audit.Logger, auditPath string) {
	t.Helper()

	// 1. 401 auth_failure
	r401 := mustDoRequest(t, http.MethodPost, baseURL+"/api/create", map[string]string{"Content-Type": "application/json"}, strings.NewReader(`{"secret":"s"}`))
	_ = r401.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, r401.StatusCode)

	// 2. 403 authz_denied
	req403, err := http.NewRequestWithContext(context.Background(), http.MethodPost, baseURL+"/api/create", strings.NewReader(`{"secret":"s"}`))
	require.NoError(t, err)
	req403.Header.Set("Content-Type", "application/json")
	req403.SetBasicAuth("guest_u", "ValidPass123!")
	r403, err := http.DefaultClient.Do(req403)
	require.NoError(t, err)
	_ = r403.Body.Close()
	assert.Equal(t, http.StatusForbidden, r403.StatusCode)

	// 3. 201 auth_success + secret_created
	reqCreate, err := http.NewRequestWithContext(context.Background(), http.MethodPost, baseURL+"/api/create/raw", bytes.NewReader([]byte("phase7-secret-blob")))
	require.NoError(t, err)
	reqCreate.Header.Set("Content-Type", "application/octet-stream")
	reqCreate.SetBasicAuth("alice", "ValidPass123!")
	rCreate, err := http.DefaultClient.Do(reqCreate)
	require.NoError(t, err)
	var created apiResponse
	require.NoError(t, json.NewDecoder(rCreate.Body).Decode(&created))
	_ = rCreate.Body.Close()
	require.Equal(t, http.StatusCreated, rCreate.StatusCode)
	require.NotEmpty(t, created.SecretID)

	// 4. 200 secret_accessed
	rRead := mustDoRequest(t, http.MethodGet, baseURL+"/api/get/"+created.SecretID, map[string]string{"Accept": "application/octet-stream"}, nil)
	_ = rRead.Body.Close()
	assert.Equal(t, http.StatusOK, rRead.StatusCode)

	// 5. 404 secret_burn_failed
	rMiss := mustDoRequest(t, http.MethodGet, baseURL+"/api/get/"+created.SecretID, nil, nil)
	_ = rMiss.Body.Close()
	assert.Equal(t, http.StatusNotFound, rMiss.StatusCode)

	// 6. 200 secret_burned
	reqBurn, err := http.NewRequestWithContext(context.Background(), http.MethodPost, baseURL+"/api/burn/"+created.SecretID, nil)
	require.NoError(t, err)
	reqBurn.SetBasicAuth("alice", "ValidPass123!")
	rBurn, err := http.DefaultClient.Do(reqBurn)
	require.NoError(t, err)
	_ = rBurn.Body.Close()
	assert.Equal(t, http.StatusOK, rBurn.StatusCode)

	// Drain & verify NDJSON compliance output
	require.NoError(t, auditLog.Close())
	rawAudit, err := os.ReadFile(auditPath) //#nosec:G304 // Test path under t.TempDir()
	require.NoError(t, err)
	auditStr := string(rawAudit)
	assert.NotContains(t, auditStr, created.SecretID, "raw secret_id must never appear in NDJSON audit log")
	assert.Contains(t, auditStr, audit.HashResourceID(created.SecretID))
	for _, evType := range []string{
		audit.EventAuthFailure,
		audit.EventAuthzDenied,
		audit.EventAuthSuccess,
		audit.EventSecretCreated,
		audit.EventSecretAccessed,
		audit.EventSecretBurnFailed,
		audit.EventSecretBurned,
	} {
		assert.Contains(t, auditStr, `"event_type":"`+evType+`"`)
	}
	assert.Contains(t, auditStr, `"storage_backend":"memory"`)

	// Verify ots_audit_events_dropped_total metric increments on drop
	collector.CountAuditEventDropped()
	mResp := mustDoRequest(t, http.MethodGet, baseURL+"/metrics", nil, nil)
	mBody, err := io.ReadAll(mResp.Body)
	require.NoError(t, err)
	_ = mResp.Body.Close()
	assert.Equal(t, http.StatusOK, mResp.StatusCode)
	assert.Contains(t, string(mBody), "ots_audit_events_dropped_total 1")
}

// TestPhase7FailClosedHTTPAndRollbackE2E verifies HTTP 503 enforcement when mandatory auditing fails or fills,
// including storage rollback on create/create_raw and AuthMiddleware fail-closed rejection.
func TestPhase7FailClosedHTTPAndRollbackE2E(t *testing.T) {
	prevMaxTotal := cust.MaxAttachmentSizeTotal
	prevSubnets := cust.MetricsAllowedSubnets
	cust.MaxAttachmentSizeTotal = 4096
	cust.MetricsAllowedSubnets = []string{"127.0.0.1/32"}
	cust.ApplyFixes()
	defer func() {
		cust.MaxAttachmentSizeTotal = prevMaxTotal
		cust.MetricsAllowedSubnets = prevSubnets
		cust.ApplyFixes()
	}()

	collector := metrics.New()
	baseStore := memory.New()
	defer func() { _ = baseStore.(io.Closer).Close() }()
	store := &auditRaceStore{Storage: baseStore}

	rPipe, wPipe := io.Pipe()
	auditLog, err := audit.NewWithWriter(wPipe, audit.Config{
		BufferSize: 1,
		FailClosed: true,
		OnDrop:     collector.CountAuditEventDropped,
	})
	require.NoError(t, err)

	api := NewAPI(store, collector)
	api.SetAuditLogger(auditLog)
	defer func() { _ = api.Close() }()
	mux := http.NewServeMux()
	api.MountAPI(mux)
	mux.Handle("GET /metrics", collector.Handler())
	srv := httptest.NewServer(mux)
	defer srv.Close()

	verifyPhase7CreateRollback(t, srv.URL, store, api, auditLog, rPipe)

	// 3. Broken writer triggers AuthMiddleware 503 Service Unavailable before auth challenge.
	verifyPhase7AuthMiddlewareFailClosed(t, store, collector)
}

func verifyPhase7CreateRollback(t *testing.T, baseURL string, store *auditRaceStore, api *APIServer, auditLog *audit.Logger, rPipe *io.PipeReader) {
	t.Helper()

	drainDone := make(chan struct{})
	drainOnce := func() {
		go func() {
			defer close(drainDone)
			_, _ = io.Copy(io.Discard, rPipe)
		}()
	}

	// Stall drainLoop inside wPipe.Write on event #1 while leaving queue slot (0/1) open for pre-flight checkAuditReady.
	require.NoError(t, auditLog.Emit(audit.Event{EventType: audit.EventSecretBurned}))
	_, readErr := rPipe.Read(make([]byte, 1))
	require.NoError(t, readErr)

	// Fill capacity-1 channel DURING store.Create to force post-create emitSecretAudit failure + rollback.
	store.onCreated = func() {
		_ = auditLog.Emit(audit.Event{EventType: audit.EventSecretBurned})
	}

	// 1. JSON /api/create passes checkAuditReady, stores secret, then hits full buffer at emitSecretAudit -> 503 + rollback + drop metric.
	respCreate := mustDoRequest(t, http.MethodPost, baseURL+"/api/create", map[string]string{"Content-Type": "application/json"}, strings.NewReader(`{"secret":"must-rollback-json"}`))
	_ = respCreate.Body.Close()
	assert.Equal(t, http.StatusServiceUnavailable, respCreate.StatusCode)

	count, err := store.Count()
	require.NoError(t, err)
	assert.Zero(t, count, "secret must be purged when fail-closed audit emit fails")
	assert.Zero(t, api.storageBytes.Load(), "reserved storage bytes must be released on audit rollback")

	// 2. Raw /api/create/raw now sees a full buffer at pre-flight checkAuditReady -> fast-fails 503 without creating.
	store.onCreated = nil
	respRaw := mustDoRequest(t, http.MethodPost, baseURL+"/api/create/raw", map[string]string{"Content-Type": "application/octet-stream"}, strings.NewReader("must-rollback-raw"))
	_ = respRaw.Body.Close()
	assert.Equal(t, http.StatusServiceUnavailable, respRaw.StatusCode)

	count, err = store.Count()
	require.NoError(t, err)
	assert.Zero(t, count)
	assert.Zero(t, api.storageBytes.Load())

	mResp := mustDoRequest(t, http.MethodGet, baseURL+"/metrics", nil, nil)
	mBody, err := io.ReadAll(mResp.Body)
	require.NoError(t, err)
	_ = mResp.Body.Close()
	assert.Equal(t, http.StatusOK, mResp.StatusCode)
	assert.Contains(t, string(mBody), "ots_audit_events_dropped_total 1")
	assert.Contains(t, string(mBody), "ots_secrets_created 0")

	drainOnce()
	require.NoError(t, auditLog.Close())
	_ = rPipe.Close()
	<-drainDone
}

func verifyPhase7AuthMiddlewareFailClosed(t *testing.T, store storage.Storage, collector *metrics.Collector) {
	t.Helper()

	prevIAM := cfg.IAMConfigFile
	prevListen := cfg.Listen
	cfg.IAMConfigFile = writeRegressionLocalIAMConfig(t, t.TempDir())
	cfg.Listen = "127.0.0.1:0"
	defer func() {
		cfg.IAMConfigFile = prevIAM
		cfg.Listen = prevListen
	}()

	rPipe, wPipe := io.Pipe()
	require.NoError(t, rPipe.Close()) // Force immediate write failure on first drainLoop Write.
	auditLog, err := audit.NewWithWriter(wPipe, audit.Config{
		BufferSize: 4,
		FailClosed: true,
		OnDrop:     collector.CountAuditEventDropped,
	})
	require.NoError(t, err)
	defer func() { _ = auditLog.Close() }()

	require.NoError(t, auditLog.Emit(audit.Event{EventType: audit.EventSecretBurned}))
	require.Eventually(t, func() bool {
		return auditLog.EnsureAvailable() != nil
	}, 2*time.Second, 10*time.Millisecond)

	api := NewAPI(store, collector)
	api.SetAuditLogger(auditLog)
	defer func() { _ = api.Close() }()
	hdl, exitCode, err := setupHTTPHandler(api)
	require.NoError(t, err)
	require.Equal(t, ExitSuccess, exitCode)

	srv := httptest.NewServer(hdl)
	defer srv.Close()

	resp := mustDoRequest(t, http.MethodPost, srv.URL+"/api/create", map[string]string{"Content-Type": "application/json"}, strings.NewReader(`{"secret":"blocked"}`))
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
}

// TestPhase7AuditBinaryFlagsAndGracefulDrainE2E compiles the real ots binary and verifies
// --log, --log-buffer-size, and --audit-fail-closed CLI wiring plus NDJSON output end-to-end.
func TestPhase7AuditBinaryFlagsAndGracefulDrainE2E(t *testing.T) {
	tmpDir := t.TempDir()
	binName := "ots-test-bin"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(tmpDir, binName)

	buildCmd := exec.CommandContext(context.Background(), "go", "build", "-o", binPath, ".") //#nosec:G204 // Controlled build into t.TempDir()
	buildOut, buildErr := buildCmd.CombinedOutput()
	require.NoError(t, buildErr, "go build failed: %s", string(buildOut))

	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	listenAddr := ln.Addr().String()
	require.NoError(t, ln.Close())

	auditPath := filepath.Join(tmpDir, "cli-audit.ndjson")
	serverLogPath := filepath.Join(tmpDir, "ots-server.log")
	serverLogFile, err := os.Create(serverLogPath) //#nosec:G304 // Test path under t.TempDir()
	require.NoError(t, err)
	defer func() { _ = serverLogFile.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, binPath, //#nosec:G204 // Controlled compiled test binary
		"--listen", listenAddr,
		"--storage-type", "mem",
		"--log", auditPath,
		"--log-buffer-size", "0",
		"--audit-fail-closed",
	)
	cmd.Stdout = serverLogFile
	cmd.Stderr = serverLogFile
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		if cmd.Process != nil && cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
	})

	baseURL := "http://" + listenAddr
	require.Eventually(t, func() bool {
		req, reqErr := http.NewRequestWithContext(context.Background(), http.MethodGet, baseURL+"/api/healthz", nil)
		if reqErr != nil {
			return false
		}
		resp, reqErr := http.DefaultClient.Do(req)
		if reqErr != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}, 10*time.Second, 50*time.Millisecond, "ots binary did not become healthy on %s", baseURL)

	cResp := mustDoRequest(t, http.MethodPost, baseURL+"/api/create", map[string]string{"Content-Type": "application/json"}, strings.NewReader(`{"secret":"cli-flag-secret"}`))
	var created apiResponse
	require.NoError(t, json.NewDecoder(cResp.Body).Decode(&created))
	_ = cResp.Body.Close()
	require.Equal(t, http.StatusCreated, cResp.StatusCode)
	require.NotEmpty(t, created.SecretID)

	gResp := mustDoRequest(t, http.MethodGet, baseURL+"/api/get/"+created.SecretID, nil, nil)
	_ = gResp.Body.Close()
	assert.Equal(t, http.StatusOK, gResp.StatusCode)

	require.Eventually(t, func() bool {
		raw, readErr := os.ReadFile(auditPath) //#nosec:G304 // Test path under t.TempDir()
		if readErr != nil {
			return false
		}
		s := string(raw)
		return strings.Contains(s, `"event_type":"secret_created"`) && strings.Contains(s, `"event_type":"secret_accessed"`)
	}, 5*time.Second, 25*time.Millisecond, "expected CLI NDJSON events were not flushed")

	if runtime.GOOS != "windows" {
		require.NoError(t, cmd.Process.Signal(os.Interrupt))
		require.NoError(t, cmd.Wait())
	} else {
		require.NoError(t, cmd.Process.Kill())
		_ = cmd.Wait()
	}
	require.NoError(t, serverLogFile.Close())

	serverLog, err := os.ReadFile(serverLogPath) //#nosec:G304 // Test path under t.TempDir()
	require.NoError(t, err)
	assert.Contains(t, string(serverLog), "buffer_size=10000")
	assert.Contains(t, string(serverLog), "fail_closed=true")
}

// TestPhase8LocalLoginSessionFlowE2E verifies login/me/logout endpoints, opaque HttpOnly cookies,
// CSRF enforcement with cookies, dual rate limiting, /api/settings auth metadata, Basic Auth fallback,
// and Redis-backed SessionStore via miniredis.
func TestPhase8LocalLoginSessionFlowE2E(t *testing.T) {
	tmpDir := t.TempDir()
	iamFile := writeRegressionLocalIAMConfig(t, tmpDir)

	prevIAM := cfg.IAMConfigFile
	prevListen := cfg.Listen
	cfg.IAMConfigFile = iamFile
	cfg.Listen = "127.0.0.1:0"
	defer func() {
		cfg.IAMConfigFile = prevIAM
		cfg.Listen = prevListen
	}()

	mr := miniredis.RunT(t)
	store, err := factory.CreateStorageEngine("redis://" + mr.Addr())
	require.NoError(t, err)
	defer closeStoreIfNeeded(store)

	collector := metrics.New()
	api := NewAPI(store, collector)
	defer func() { _ = api.Close() }()

	hdl, exitCode, err := setupHTTPHandler(api)
	require.NoError(t, err)
	require.Equal(t, ExitSuccess, exitCode)

	srv := httptest.NewServer(hdl)
	defer srv.Close()

	verifyPhase8LocalSessionEndpoints(t, srv.URL, mr)
}

func verifyPhase8LocalSessionEndpoints(t *testing.T, baseURL string, mr *miniredis.Miniredis) {
	t.Helper()

	// 1. /api/settings preserves existing config fields + adds authRequired/authProvider.
	sResp := mustDoRequest(t, http.MethodGet, baseURL+"/api/settings", nil, nil)
	var settings map[string]any
	require.NoError(t, json.NewDecoder(sResp.Body).Decode(&settings))
	_ = sResp.Body.Close()
	assert.Equal(t, http.StatusOK, sResp.StatusCode)
	assert.Equal(t, true, settings["authRequired"])
	assert.Equal(t, "local", settings["authProvider"])
	assert.Contains(t, settings, "acceptedFileTypes")

	// 2. Unauthenticated /api/auth/me returns 401 JSON without Basic challenge header.
	meUnauth := mustDoRequest(t, http.MethodGet, baseURL+"/api/auth/me", nil, nil)
	_ = meUnauth.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, meUnauth.StatusCode)
	assert.Empty(t, meUnauth.Header.Get("WWW-Authenticate"))

	// 3. Valid login sets HttpOnly SameSite=Lax ots_session cookie and stores SHA-256 key in Redis.
	loginResp := mustDoRequest(t, http.MethodPost, baseURL+"/api/auth/login",
		map[string]string{"Content-Type": "application/json"},
		strings.NewReader(`{"username":"alice","password":"ValidPass123!"}`))
	_ = loginResp.Body.Close()
	require.Equal(t, http.StatusOK, loginResp.StatusCode)
	require.NotEmpty(t, loginResp.Cookies())
	sessionCookie := loginResp.Cookies()[0]
	assert.Equal(t, auth.SessionCookieName, sessionCookie.Name)
	assert.True(t, sessionCookie.HttpOnly)
	assert.Equal(t, http.SameSiteLaxMode, sessionCookie.SameSite)
	assert.False(t, sessionCookie.Secure)

	hasRedisSession := false
	for _, k := range mr.Keys() {
		if strings.HasPrefix(k, "io.ots.session:") {
			hasRedisSession = true
			assert.NotContains(t, k, sessionCookie.Value)
		}
	}
	assert.True(t, hasRedisSession, "RedisSessionStore must persist hashed session token in Redis")

	// 4. Session cookie authorizes /api/auth/me, /api/create/raw, CSRF blocks cross-site, logout revokes, and Basic Auth fallback works.
	verifyPhase8SessionActionsAndLogout(t, baseURL, sessionCookie)

	// 5. Verify guest_u 403 RBAC, per-IP 429 on /api/auth/login without audit logger, and auth audit path sanitization.
	verifyPhase8RBACAndLoginRateLimit(t, baseURL)
}

func verifyPhase8RBACAndLoginRateLimit(t *testing.T, baseURL string) {
	t.Helper()

	guestLogin := mustDoRequest(t, http.MethodPost, baseURL+"/api/auth/login",
		map[string]string{"Content-Type": "application/json"},
		strings.NewReader(`{"username":"guest_u","password":"ValidPass123!"}`))
	_ = guestLogin.Body.Close()
	require.Equal(t, http.StatusOK, guestLogin.StatusCode)
	require.NotEmpty(t, guestLogin.Cookies())
	guestCookie := guestLogin.Cookies()[0]

	wReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, baseURL+"/api/isWritable", nil)
	require.NoError(t, err)
	wReq.AddCookie(guestCookie)
	wResp, err := http.DefaultClient.Do(wReq)
	require.NoError(t, err)
	_ = wResp.Body.Close()
	assert.Equal(t, http.StatusForbidden, wResp.StatusCode)

	// Trigger per-account/per-IP 429 via HTTP without audit logger attached (verifies WithClientIPResolver).
	for range 5 {
		badResp := mustDoRequest(t, http.MethodPost, baseURL+"/api/auth/login",
			map[string]string{"Content-Type": "application/json"},
			strings.NewReader(`{"username":"guest_u","password":"WrongPassword!"}`))
		_ = badResp.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, badResp.StatusCode)
	}
	rateResp := mustDoRequest(t, http.MethodPost, baseURL+"/api/auth/login",
		map[string]string{"Content-Type": "application/json"},
		strings.NewReader(`{"username":"guest_u","password":"ValidPass123!"}`))
	_ = rateResp.Body.Close()
	assert.Equal(t, http.StatusTooManyRequests, rateResp.StatusCode)
	assert.NotEmpty(t, rateResp.Header.Get("Retry-After"))

	assert.Equal(t, "/api/auth/login", audit.SanitizeAuditPath("/auth/login"))
	assert.Equal(t, "/api/auth/logout", audit.SanitizeAuditPath("/auth/logout"))
}

func verifyPhase8SessionActionsAndLogout(t *testing.T, baseURL string, sessionCookie *http.Cookie) {
	t.Helper()

	meReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, baseURL+"/api/auth/me", nil)
	require.NoError(t, err)
	meReq.AddCookie(sessionCookie)
	meResp, err := http.DefaultClient.Do(meReq)
	require.NoError(t, err)
	var meBody map[string]any
	require.NoError(t, json.NewDecoder(meResp.Body).Decode(&meBody))
	_ = meResp.Body.Close()
	assert.Equal(t, http.StatusOK, meResp.StatusCode)
	assert.Equal(t, true, meBody["authenticated"])
	assert.Equal(t, "alice", meBody["username"])

	createReq, err := http.NewRequestWithContext(context.Background(), http.MethodPost, baseURL+"/api/create/raw", strings.NewReader("phase8-session-secret"))
	require.NoError(t, err)
	createReq.Header.Set("Content-Type", "application/octet-stream")
	createReq.AddCookie(sessionCookie)
	cResp, err := http.DefaultClient.Do(createReq)
	require.NoError(t, err)
	var created apiResponse
	require.NoError(t, json.NewDecoder(cResp.Body).Decode(&created))
	_ = cResp.Body.Close()
	require.Equal(t, http.StatusCreated, cResp.StatusCode)
	require.NotEmpty(t, created.SecretID)

	// Cross-origin CSRF with valid session cookie is rejected with 403 Forbidden.
	csrfReq, err := http.NewRequestWithContext(context.Background(), http.MethodPost, baseURL+"/api/create/raw", strings.NewReader("csrf-blocked"))
	require.NoError(t, err)
	csrfReq.Header.Set("Content-Type", "application/octet-stream")
	csrfReq.Header.Set("Sec-Fetch-Site", "cross-site")
	csrfReq.AddCookie(sessionCookie)
	csrfResp, err := http.DefaultClient.Do(csrfReq)
	require.NoError(t, err)
	_ = csrfResp.Body.Close()
	assert.Equal(t, http.StatusForbidden, csrfResp.StatusCode)

	// Recipient can redeem anonymously.
	rGet := mustDoRequest(t, http.MethodGet, baseURL+"/api/get/"+created.SecretID, map[string]string{"Accept": "application/octet-stream"}, nil)
	rawGot, err := io.ReadAll(rGet.Body)
	require.NoError(t, err)
	_ = rGet.Body.Close()
	assert.Equal(t, http.StatusOK, rGet.StatusCode)
	assert.Equal(t, "phase8-session-secret", string(rawGot))

	// 5. Logout revokes session cookie cleanly.
	outReq, err := http.NewRequestWithContext(context.Background(), http.MethodPost, baseURL+"/api/auth/logout", nil)
	require.NoError(t, err)
	outReq.AddCookie(sessionCookie)
	outResp, err := http.DefaultClient.Do(outReq)
	require.NoError(t, err)
	_ = outResp.Body.Close()
	assert.Equal(t, http.StatusOK, outResp.StatusCode)

	meAfterReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, baseURL+"/api/auth/me", nil)
	require.NoError(t, err)
	meAfterReq.AddCookie(sessionCookie)
	meAfterResp, err := http.DefaultClient.Do(meAfterReq)
	require.NoError(t, err)
	_ = meAfterResp.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, meAfterResp.StatusCode)

	// 6. Basic Auth continues working for CLI/API automation.
	basicReq, err := http.NewRequestWithContext(context.Background(), http.MethodPost, baseURL+"/api/create/raw", strings.NewReader("cli-basic-ok"))
	require.NoError(t, err)
	basicReq.Header.Set("Content-Type", "application/octet-stream")
	basicReq.SetBasicAuth("alice", "ValidPass123!")
	basicResp, err := http.DefaultClient.Do(basicReq)
	require.NoError(t, err)
	_ = basicResp.Body.Close()
	assert.Equal(t, http.StatusCreated, basicResp.StatusCode)
}

func setupMemcachedAdminServer(t *testing.T) *httptest.Server {
	t.Helper()
	mcAddr := startLoopbackMemcached(t)
	store, err := factory.CreateStorageEngine("memcached://" + mcAddr)
	require.NoError(t, err)

	api := NewAPI(store, testCollector)
	t.Cleanup(func() { _ = api.Close() })

	la, err := auth.NewLocalAuthenticator(filepath.Join(t.TempDir(), "users.yaml"))
	require.NoError(t, err)
	h, err := auth.HashPassword("AdminPass!1")
	require.NoError(t, err)
	require.NoError(t, la.AddUser(auth.UserRecord{Username: "admin", Provider: "local", Hash: h, Groups: []string{"OTS-Admins"}}))
	require.NoError(t, la.SaveUsers())

	am, err := auth.NewAuthMiddleware(auth.IAMConfig{
		Enabled:   true,
		Connector: "local",
		Policy:    auth.IAMPolicy{DefaultPolicy: "allow", AdminGroups: []string{"OTS-Admins"}},
	}, la)
	require.NoError(t, err)
	t.Cleanup(func() { _ = am.Close() })
	api.SetAuthMiddleware(am)
	api.SetAdminUserDirectory(la)

	mux := http.NewServeMux()
	api.MountAPI(mux)
	srv := httptest.NewServer(am.Handler(mux))
	t.Cleanup(srv.Close)
	return srv
}

func TestMemcachedPurgeAndBinaryMultiReadE2E(t *testing.T) {
	prevReads, prevDisReus := cust.MaxSecretReads, cust.DisableReusabilityOverride
	cust.MaxSecretReads = 3
	cust.DisableReusabilityOverride = false
	defer func() {
		cust.MaxSecretReads = prevReads
		cust.DisableReusabilityOverride = prevDisReus
	}()

	srv := setupMemcachedAdminServer(t)

	// 1. Non-UTF-8 binary multi-read round-trip on Memcached
	authHdr := "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:AdminPass!1"))
	raw := []byte{0x00, 0xFF, 0xFE, 0x80, 'M', 'C'}
	rCreate := mustDoRequest(t, http.MethodPost, srv.URL+"/api/create/raw?reads=2", map[string]string{"Content-Type": "application/octet-stream", "Authorization": authHdr}, bytes.NewReader(raw))
	var cr apiResponse
	require.NoError(t, json.NewDecoder(rCreate.Body).Decode(&cr))
	_ = rCreate.Body.Close()
	require.Equal(t, http.StatusCreated, rCreate.StatusCode)

	for _, wantRem := range []string{"1", "0"} {
		rGet := mustDoRequest(t, http.MethodGet, srv.URL+"/api/get/"+cr.SecretID, map[string]string{"Accept": "application/octet-stream"}, nil)
		got, readErr := io.ReadAll(rGet.Body)
		_ = rGet.Body.Close()
		require.NoError(t, readErr)
		assert.Equal(t, http.StatusOK, rGet.StatusCode)
		assert.Equal(t, wantRem, rGet.Header.Get("X-Reads-Remaining"))
		assert.Equal(t, raw, got)
	}

	// 2. Purge by redis_key_hash returns 501 Not Implemented; purge by secret_id succeeds with 200 OK
	rCreate2 := mustDoRequest(t, http.MethodPost, srv.URL+"/api/create/raw", map[string]string{"Authorization": authHdr}, strings.NewReader("mc-purge-target"))
	var cr2 apiResponse
	require.NoError(t, json.NewDecoder(rCreate2.Body).Decode(&cr2))
	_ = rCreate2.Body.Close()
	require.Equal(t, http.StatusCreated, rCreate2.StatusCode)

	reqHashPurge, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/api/admin/purge",
		strings.NewReader(`{"redis_key_hash":"`+audit.HashResourceID(cr2.SecretID)+`"}`))
	require.NoError(t, err)
	reqHashPurge.SetBasicAuth("admin", "AdminPass!1")
	reqHashPurge.Header.Set("Content-Type", "application/json")
	rHashPurge, err := http.DefaultClient.Do(reqHashPurge)
	require.NoError(t, err)
	_ = rHashPurge.Body.Close()
	assert.Equal(t, http.StatusNotImplemented, rHashPurge.StatusCode)

	reqIDPurge, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/api/admin/purge",
		strings.NewReader(`{"secret_id":"`+cr2.SecretID+`"}`))
	require.NoError(t, err)
	reqIDPurge.SetBasicAuth("admin", "AdminPass!1")
	reqIDPurge.Header.Set("Content-Type", "application/json")
	rIDPurge, err := http.DefaultClient.Do(reqIDPurge)
	require.NoError(t, err)
	_ = rIDPurge.Body.Close()
	assert.Equal(t, http.StatusOK, rIDPurge.StatusCode)

	rGone := mustDoRequest(t, http.MethodGet, srv.URL+"/api/get/"+cr2.SecretID, nil, nil)
	_ = rGone.Body.Close()
	assert.Equal(t, http.StatusNotFound, rGone.StatusCode)
}
