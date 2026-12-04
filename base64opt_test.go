package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/edsilegxrepo/ots/pkg/storage"
	"github.com/edsilegxrepo/ots/pkg/storage/badger"
	"github.com/edsilegxrepo/ots/pkg/storage/memory"
	"github.com/edsilegxrepo/ots/pkg/storage/redis"
	"github.com/edsilegxrepo/ots/pkg/storage/sqlite"
)

func TestRawBinaryStreamingEndpointE2E(t *testing.T) {
	store := memory.New()
	apiServer := NewAPI(store, testCollector)

	router := http.NewServeMux()
	apiServer.Register(router)

	testServer := httptest.NewServer(router)
	defer testServer.Close()

	// 1. Submit raw binary payload via POST /api/create/raw
	binaryContent := []byte{0x00, 0xFF, 0xDE, 0xAD, 0xBE, 0xEF, 0x42, 0x13, 0x37}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, testServer.URL+"/create/raw", bytes.NewReader(binaryContent))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/octet-stream")

	client := &http.Client{}
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusCreated, resp.StatusCode)

	var createResp apiResponse
	err = json.NewDecoder(resp.Body).Decode(&createResp)
	require.NoError(t, err)
	assert.True(t, createResp.Success)
	assert.NotEmpty(t, createResp.SecretID)

	// 2. Fetch created secret via GET /api/get/{id}
	getReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, testServer.URL+"/get/"+createResp.SecretID, nil)
	require.NoError(t, err)
	getResp, err := client.Do(getReq)
	require.NoError(t, err)
	defer func() { _ = getResp.Body.Close() }()

	assert.Equal(t, http.StatusOK, getResp.StatusCode)

	var readResp apiResponse
	err = json.NewDecoder(getResp.Body).Decode(&readResp)
	require.NoError(t, err)
	assert.True(t, readResp.Success)
	assert.Equal(t, "base64", readResp.SecretEncoding)
	decodedBytes, err := base64.StdEncoding.DecodeString(readResp.Secret)
	require.NoError(t, err)
	assert.Equal(t, binaryContent, decodedBytes)

	// 3. Also verify lossless raw octet-stream retrieval via Accept: application/octet-stream
	reqRaw2, err := http.NewRequestWithContext(t.Context(), http.MethodPost, testServer.URL+"/create/raw", bytes.NewReader(binaryContent))
	require.NoError(t, err)
	respRaw2, err := client.Do(reqRaw2)
	require.NoError(t, err)
	defer func() { _ = respRaw2.Body.Close() }()
	require.Equal(t, http.StatusCreated, respRaw2.StatusCode)
	var createResp2 apiResponse
	require.NoError(t, json.NewDecoder(respRaw2.Body).Decode(&createResp2))

	getOctetReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, testServer.URL+"/get/"+createResp2.SecretID, nil)
	require.NoError(t, err)
	getOctetReq.Header.Set("Accept", "application/octet-stream")
	getOctetResp, err := client.Do(getOctetReq)
	require.NoError(t, err)
	defer func() { _ = getOctetResp.Body.Close() }()
	require.Equal(t, http.StatusOK, getOctetResp.StatusCode)
	octetBytes, err := io.ReadAll(getOctetResp.Body)
	require.NoError(t, err)
	assert.Equal(t, binaryContent, octetBytes)
}

func TestCreateRequestMaxBytes413(t *testing.T) {
	origMax := cust.MaxSecretSize
	cust.MaxSecretSize = 64
	defer func() { cust.MaxSecretSize = origMax }()

	store := memory.New()
	apiSrv := NewAPI(store, testCollector)
	router := http.NewServeMux()
	apiSrv.Register(router)

	testServer := httptest.NewServer(router)
	defer testServer.Close()

	// Oversized JSON body (> 64 bytes + 1 MiB envelope) returns 413 Request Entity Too Large
	oversizedJSON := `{"secret":"` + strings.Repeat("X", (1<<20)+128) + `"}`
	reqJSON, err := http.NewRequestWithContext(t.Context(), http.MethodPost, testServer.URL+"/create", strings.NewReader(oversizedJSON))
	require.NoError(t, err)
	reqJSON.Header.Set("Content-Type", "application/json")
	respJSON, err := (&http.Client{}).Do(reqJSON)
	require.NoError(t, err)
	defer func() { _ = respJSON.Body.Close() }()
	assert.Equal(t, http.StatusRequestEntityTooLarge, respJSON.StatusCode)

	// Oversized raw binary body (> 64 bytes) returns 413 Request Entity Too Large
	oversizedRaw := bytes.Repeat([]byte{0x41}, 128)
	reqRaw, err := http.NewRequestWithContext(t.Context(), http.MethodPost, testServer.URL+"/create/raw", bytes.NewReader(oversizedRaw))
	require.NoError(t, err)
	reqRaw.Header.Set("Content-Type", "application/octet-stream")
	respRaw, err := (&http.Client{}).Do(reqRaw)
	require.NoError(t, err)
	defer func() { _ = respRaw.Body.Close() }()
	assert.Equal(t, http.StatusRequestEntityTooLarge, respRaw.StatusCode)
}

func TestBinaryStorageNormalizationCrossBackends(t *testing.T) {
	store := memory.New()
	rawPayload := []byte("Raw Binary Storage Normalization Test Blob")

	// Store raw payload
	id, err := store.Create(rawPayload, 5*time.Minute, 1)
	require.NoError(t, err)
	assert.NotEmpty(t, id)

	// Retrieve raw payload
	fetched, readsRemaining, err := store.ReadAndDestroy(id)
	require.NoError(t, err)
	assert.Equal(t, 0, readsRemaining)
	assert.Equal(t, rawPayload, fetched)

	// Verify one-time destruction
	_, _, err = store.ReadAndDestroy(id)
	require.Error(t, err)
}

func TestLiveServerBase64OptAllBackendsE2E(t *testing.T) {
	prevReads, prevDisReus := cust.MaxSecretReads, cust.DisableReusabilityOverride
	cust.MaxSecretReads = 3
	cust.DisableReusabilityOverride = false
	defer func() {
		cust.MaxSecretReads = prevReads
		cust.DisableReusabilityOverride = prevDisReus
	}()

	sqliteStore, err := sqlite.New("sqlite://:memory:")
	require.NoError(t, err)
	defer func() { _ = sqliteStore.Close() }()

	badgerStore, err := badger.New("badger://:memory:")
	require.NoError(t, err)
	defer func() { _ = badgerStore.Close() }()

	mr := miniredis.RunT(t)
	redisStore, err := redis.New("redis://" + mr.Addr() + "/0")
	require.NoError(t, err)
	defer func() {
		if cl, ok := redisStore.(io.Closer); ok {
			_ = cl.Close()
		}
	}()

	backends := map[string]storage.Storage{
		"Memory": memory.New(),
		"SQLite": sqliteStore,
		"Badger": badgerStore,
		"Redis":  redisStore,
	}

	rawBinaryPayload := []byte{0x00, 0xFF, 0xFE, 0x80, 'O', 'T', 'S', 0x13, 0x37}

	for name, st := range backends {
		t.Run("Raw_Streaming_E2E_"+name, func(t *testing.T) {
			apiServer := NewAPI(st, testCollector)
			router := http.NewServeMux()
			apiServer.Register(router)

			server := httptest.NewServer(router)
			defer server.Close()

			// 1. Post non-UTF-8 binary data to /create/raw?reads=2
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+"/create/raw?reads=2", bytes.NewReader(rawBinaryPayload))
			require.NoError(t, err)
			req.Header.Set("Content-Type", "application/octet-stream")

			client := &http.Client{}
			resp, err := client.Do(req)
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()

			assert.Equal(t, http.StatusCreated, resp.StatusCode)

			var createResp apiResponse
			err = json.NewDecoder(resp.Body).Decode(&createResp)
			require.NoError(t, err)
			assert.True(t, createResp.Success)
			assert.NotEmpty(t, createResp.SecretID)

			// 2. Fetch raw binary data twice via Accept: application/octet-stream
			for _, wantRem := range []string{"1", "0"} {
				getReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/get/"+createResp.SecretID, nil)
				require.NoError(t, err)
				getReq.Header.Set("Accept", "application/octet-stream")
				getResp, err := client.Do(getReq)
				require.NoError(t, err)
				gotBytes, readErr := io.ReadAll(getResp.Body)
				_ = getResp.Body.Close()
				require.NoError(t, readErr)

				assert.Equal(t, http.StatusOK, getResp.StatusCode)
				assert.Equal(t, wantRem, getResp.Header.Get("X-Reads-Remaining"))
				assert.Equal(t, rawBinaryPayload, gotBytes)
			}
		})
	}
}
