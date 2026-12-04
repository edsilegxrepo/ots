package client

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGeneratePassword(t *testing.T) {
	pass, err := genPass()
	require.NoError(t, err)

	assert.Len(t, pass, PasswordLength)
	assert.Regexp(t, `^[0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ]+$`, pass)
}

func TestIntegration(t *testing.T) {
	s := Secret{
		Secret: "I'm a secret!",
		Attachments: []SecretAttachment{{
			Name:    "secret.txt",
			Type:    "text/plain",
			Content: []byte("I'm a very secret file.\n"),
		}},
	}

	var storedSecret []byte
	testServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/create/raw" {
			var err error
			storedSecret, err = io.ReadAll(r.Body)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"success":true,"secret_id":"local_sec_100"}`))
			return
		}
		if r.URL.Path == "/api/get/local_sec_100" {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(storedSecret)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer testServer.Close()

	secretURL, _, err := Create(testServer.URL, s, time.Minute)
	require.NoError(t, err)
	assert.Contains(t, secretURL, "#local_sec_100%7C")

	apiSecret, err := Fetch(secretURL)
	require.NoError(t, err)

	assert.Equal(t, s.Secret, apiSecret.Secret)
	require.Len(t, apiSecret.Attachments, 1)
	assert.Equal(t, s.Attachments[0].Name, apiSecret.Attachments[0].Name)
	assert.Equal(t, s.Attachments[0].Type, apiSecret.Attachments[0].Type)
	assert.Equal(t, s.Attachments[0].Content, apiSecret.Attachments[0].Content)
}

func TestCreateErrorHandlingAndExpireQuery(t *testing.T) {
	// Test Create with custom expireIn parameter
	s := Secret{Secret: "test_secret"}

	var queryExpire string
	testServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queryExpire = r.URL.Query().Get("expire")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"success":true,"secret_id":"12345"}`))
	}))
	defer testServer.Close()

	secretURL, _, err := Create(testServer.URL, s, 3600*time.Second)
	require.NoError(t, err)
	assert.Equal(t, "3600", queryExpire)
	assert.Contains(t, secretURL, "#12345%7C")

	// Test server returning HTTP 400 Bad Request
	errServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"bad request"}`))
	}))
	defer errServer.Close()

	_, _, err = Create(errServer.URL, s, 0)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "http error: status 400")

	// Test server returning invalid JSON
	invalidJSONServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`not_json`))
	}))
	defer invalidJSONServer.Close()

	_, _, err = Create(invalidJSONServer.URL, s, 0)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "decoding response")
}

func TestFetchErrorHandling(t *testing.T) {
	// Test Fetch returning HTTP 404 Not Found
	errServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer errServer.Close()

	_, err := Fetch(errServer.URL + "/#dummyid|dummypass")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unexpected HTTP status 404")

	// Test Fetch returning non-OTSGCM2 / corrupt payload
	invalidPayloadServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`invalid_binary_payload`))
	}))
	defer invalidPayloadServer.Close()

	_, err = Fetch(invalidPayloadServer.URL + "/#dummyid|dummypass")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrDecryptionFailed)
}

func TestLoadSettingsErrorHandling(t *testing.T) {
	// Test LoadSettings with invalid URL
	_, err := LoadSettings(":%invalid_url")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "parsing instance URL")

	// Test LoadSettings returning 404 Not Found
	notFoundServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer notFoundServer.Close()

	_, err = LoadSettings(notFoundServer.URL)
	require.ErrorIs(t, err, errSettingsNotFound)

	// Test LoadSettings returning invalid JSON
	invalidServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`invalid_json`))
	}))
	defer invalidServer.Close()

	_, err = LoadSettings(invalidServer.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "decoding response")
}

func TestClientCreateWithOptsMultiRead(t *testing.T) {
	var receivedRawBody []byte
	var receivedReads string
	testServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/create/raw" {
			receivedReads = r.URL.Query().Get("reads")
			var err error
			receivedRawBody, err = io.ReadAll(r.Body)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"success":true,"secret_id":"raw_secret_999"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer testServer.Close()

	s := Secret{Secret: "CLI Raw Binary Secret Message"} //#nosec:G101 // Test dummy payload
	secretURL, _, err := CreateWithOpts(testServer.URL, s, CreateOpts{Reads: 1})
	require.NoError(t, err)
	assert.Contains(t, secretURL, "#raw_secret_999")
	assert.NotEmpty(t, receivedRawBody)
	assert.Empty(t, receivedReads)

	// Multi-read secrets also use raw binary transport via ?reads=N
	secretURL2, _, err := CreateWithOpts(testServer.URL, s, CreateOpts{Reads: 2})
	require.NoError(t, err)
	assert.Contains(t, secretURL2, "#raw_secret_999")
	assert.Equal(t, "2", receivedReads)
}

func TestBurn(t *testing.T) {
	var requestedPath string
	var requestedMethod string

	testServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestedPath = r.URL.Path
		requestedMethod = r.Method
		if r.URL.Path == "/api/burn/target_secret_123" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"success":true,"reads_remaining":0}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer testServer.Close()

	// 1. Test Burn with unified secret URL
	secretURL := testServer.URL + "/#target_secret_123%7Cpassword_abc"
	err := Burn(secretURL)
	require.NoError(t, err)
	assert.Equal(t, "/api/burn/target_secret_123", requestedPath)
	assert.Equal(t, http.MethodPost, requestedMethod)

	// 2. Test Burn with base short URL (Channel 1) on subpath with query stripped
	var requestedRawQuery string
	subpathServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestedPath = r.URL.Path
		requestedMethod = r.Method
		requestedRawQuery = r.URL.RawQuery
		if r.URL.Path == "/ots/api/burn/target_secret_123" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"success":true,"reads_remaining":0}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer subpathServer.Close()

	shortURL := subpathServer.URL + "/ots/?foo=bar#target_secret_123"
	err = Burn(shortURL)
	require.NoError(t, err)
	assert.Equal(t, "/ots/api/burn/target_secret_123", requestedPath)
	assert.Equal(t, http.MethodPost, requestedMethod)
	assert.Empty(t, requestedRawQuery)

	// 3. Test Burn returning HTTP 404
	errServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer errServer.Close()

	err = Burn(errServer.URL + "/#missing_secret%7Cpass")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unexpected HTTP status 404")
}

func TestSplitSecretURLAndFetchWithKey(t *testing.T) {
	// Test SplitSecretURL valid
	unifiedURL := "http://localhost:3000/#secret123%7Cpass456"
	baseURL, key, err := SplitSecretURL(unifiedURL)
	require.NoError(t, err)
	assert.Equal(t, "http://localhost:3000/#secret123", baseURL)
	assert.Equal(t, "pass456", key)

	// Test SplitSecretURL invalid fragment format
	_, _, err = SplitSecretURL("http://localhost:3000/#no_pipe_key")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "missing decryption key fragment")

	// Test SplitSecretURL invalid URL
	_, _, err = SplitSecretURL(":%invalid_url")
	require.Error(t, err)

	// Test FetchWithKey missing key
	_, err = FetchWithKey("http://localhost:3000/#secret123", "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "decryption key missing")

	// Test Burn invalid URL or missing secret ID
	err = Burn(":%invalid_url")
	require.Error(t, err)

	err = Burn("http://localhost:3000/#")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "missing secret ID")

	// Edge-case URL parsing errors
	_, _, err = CreateWithOpts(":%invalid_url", Secret{}, CreateOpts{})
	require.Error(t, err)

	_, err = FetchWithKey(":%invalid_url", "key")
	require.Error(t, err)

	_, err = FetchWithKey("http://localhost/#invalid%XX", "")
	require.Error(t, err)

	err = Burn("http://localhost/#invalid%XX")
	require.Error(t, err)
}

func TestLoadSettingsSuccessAndRequestFailure(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"appTitle":"Test Instance"}`))
	}))
	defer s.Close()

	cust, err := LoadSettings(s.URL)
	require.NoError(t, err)
	assert.Equal(t, "Test Instance", cust.AppTitle)

	_, err = LoadSettings("http://127.0.0.1:0/unreachable")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrNetwork)
}

func TestClientTypedErrors(t *testing.T) {
	statusCases := []struct {
		status int
		want   error
	}{
		{http.StatusNotFound, ErrSecretNotFound},
		{http.StatusUnauthorized, ErrUnauthorized},
		{http.StatusForbidden, ErrForbidden},
		{http.StatusTooManyRequests, ErrRateLimited},
		{http.StatusRequestEntityTooLarge, ErrPayloadTooLarge},
		{http.StatusInsufficientStorage, ErrStorageFull},
	}

	for _, tc := range statusCases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.status)
		}))
		_, _, err := Create(srv.URL, Secret{Secret: "hello"}, time.Minute)
		srv.Close()
		require.Error(t, err)
		require.ErrorIs(t, err, tc.want)

		var statusErr *HTTPStatusError
		require.ErrorAs(t, err, &statusErr)
		assert.Equal(t, tc.status, statusErr.StatusCode)
	}

	_, err := Fetch(":%invalid_url")
	require.ErrorIs(t, err, ErrInvalidURL)

	_, err = FetchWithKey("http://localhost:3000/#secret123", "")
	require.ErrorIs(t, err, ErrDecryptionFailed)
}

func TestClientContextCancellationBurnErrorsAndSplitEdges(t *testing.T) {
	// FetchWithKeyContext with wrong key -> ErrDecryptionFailed; subpath Burn routes to /subpath/api/burn/{id}
	pass := "RightKey123456789012345678901234" //#nosec:G101 // Test key
	cipherBytes, err := Secret{Secret: "split-payload"}.serialize(pass)
	require.NoError(t, err)

	var gotBurnPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sub/api/get/id-1":
			_, _ = w.Write(cipherBytes)
		case "/sub/api/burn/id-1":
			gotBurnPath = r.URL.Path
			w.WriteHeader(http.StatusOK)
		case "/api/burn/err401":
			w.WriteHeader(http.StatusUnauthorized)
		case "/api/burn/err403":
			w.WriteHeader(http.StatusForbidden)
		case "/api/burn/err500":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	_, err = FetchWithKeyContext(t.Context(), srv.URL+"/sub/#id-1", "WrongKey123456789012345678901234")
	require.ErrorIs(t, err, ErrDecryptionFailed)

	got, err := FetchWithKeyContext(t.Context(), srv.URL+"/sub/#id-1", pass)
	require.NoError(t, err)
	assert.Equal(t, "split-payload", got.Secret)

	cancelCtx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = FetchWithKeyContext(cancelCtx, srv.URL+"/sub/#id-1", pass)
	require.ErrorIs(t, err, ErrNetwork)

	require.NoError(t, Burn(srv.URL+"/sub/#id-1%7C"+pass))
	assert.Equal(t, "/sub/api/burn/id-1", gotBurnPath)

	for tcPath, wantErr := range map[string]error{
		"err401": ErrUnauthorized,
		"err403": ErrForbidden,
	} {
		err = Burn(srv.URL + "/#" + tcPath + "%7Ckey")
		require.ErrorIs(t, err, wantErr)
	}
	err = Burn(srv.URL + "/#err500%7Ckey")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unexpected HTTP status 500")

	base, key, err := SplitSecretURL("http://localhost:3000/#|keyOnly")
	require.NoError(t, err)
	assert.Equal(t, "http://localhost:3000/", base)
	assert.Equal(t, "keyOnly", key)
}
