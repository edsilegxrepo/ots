// Package client implements a client library for OTS supporting the
// OTSMeta content format for file upload support.
//
// Objectives:
// - Implements zero-knowledge client-side encryption and decryption of secrets and file attachments.
// - Provides a Go SDK for creating, fetching, and dual-channel splitting of OTS secret URLs.
// - Ensures cross-interoperability between the Go CLI, Go SDK, and Vue SPA browser frontend.
//
// Core Components:
// - Create: Generates a cryptographically secure key, encrypts secret & attachments via PBKDF2/AES, and posts to server.
// - Fetch: Retrieves encrypted secret blob from server and decrypts payload using URL fragment key.
// - FetchWithKey: Supports dual-channel decryption when secret URL and key are transmitted separately (Issue #208).
// - SplitSecretURL: Utility function splitting unified URL into base URL (#secret_id) and decryption key.
//
// Data Flow:
// 1. Secret Payload -> PBKDF2/OpenSSL AES Encryption -> JSON Payload -> POST /api/create -> Server returns Secret ID.
// 2. Secret URL -> GET /api/get/{secret_id} -> Server returns Encrypted Blob -> Client Decrypts Payload via Key -> Secret Restored.
package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
)

type (
	// HTTPClientIntf describes a minimal interface to be fulfilled
	// by the given HTTP client. This can be used for mocking and to
	// pass in authenticated clients
	HTTPClientIntf interface {
		// Do is the expected method on the HTTP client to do the request
		Do(*http.Request) (*http.Response, error)
	}

	// CreateOpts specifies configurable parameters for secret creation in the Go client SDK.
	CreateOpts struct {
		ExpireIn time.Duration
		Reads    int
	}

	bodyBuilderFn func(u *url.URL, data []byte, opts CreateOpts) (*url.URL, io.Reader, string, error)

	createSpec struct {
		buildBody  bodyBuilderFn
		fallback   *createSpec
		singleRead bool
	}
)

// HTTPClient defines the client to use for create and fetch requests
// and can be overwritten to provide authentication
var HTTPClient HTTPClientIntf = http.DefaultClient

// Logger can be set to enable logging from the library. By default
// all log-messages will be discarded.
var Logger *logrus.Entry

// PasswordLength defines the length of the generated encryption password
var PasswordLength = 32

// RequestTimeout defines how long the request to the OTS instance for
// create and fetch may take. Can be overridden programmatically or via OTS_CLIENT_TIMEOUT env var.
var RequestTimeout = 30 * time.Second

// UserAgent defines the user-agent to send when interacting with an
// OTS instance. When using this library please set this to something
// the operator of the instance can determine your client from and
// provide an URL to useful information about your tool.
var UserAgent = "ots-client/1.x +https://github.com/edsilegxrepo/ots"

func init() {
	l := logrus.New()
	l.SetOutput(io.Discard)
	Logger = logrus.NewEntry(l)

	if env := os.Getenv("OTS_CLIENT_TIMEOUT"); env != "" {
		if d, err := time.ParseDuration(env); err == nil && d > 0 {
			RequestTimeout = d
		}
	}
}

// Create serializes the secret and creates a new secret on the
// instance given by its URL using the default RequestTimeout.
//
// The given URL should point to the frontend of the instance. Do not
// include the API paths, they are added automatically. For the
// expireIn parameter zero value can be used to use server-default.
func Create(instanceURL string, secret Secret, expireIn time.Duration) (string, time.Time, error) {
	ctx, cancel := context.WithTimeout(context.Background(), RequestTimeout)
	defer cancel()
	return CreateWithContext(ctx, instanceURL, secret, expireIn)
}

// CreateWithContext serializes the secret and creates a new secret using the caller's context.
func CreateWithContext(ctx context.Context, instanceURL string, secret Secret, expireIn time.Duration) (string, time.Time, error) {
	return CreateWithOptsContext(ctx, instanceURL, secret, CreateOpts{
		ExpireIn: expireIn,
		Reads:    1,
	})
}

// CreateWithOpts serializes the secret and creates a new secret with customizable options.
func CreateWithOpts(instanceURL string, secret Secret, opts CreateOpts) (string, time.Time, error) {
	ctx, cancel := context.WithTimeout(context.Background(), RequestTimeout)
	defer cancel()
	return CreateWithOptsContext(ctx, instanceURL, secret, opts)
}

// CreateWithOptsContext serializes the secret and creates a new secret with options under the given context.
func CreateWithOptsContext(ctx context.Context, instanceURL string, secret Secret, opts CreateOpts) (string, time.Time, error) {
	return executeCreate(ctx, instanceURL, secret, opts, jsonCreateSpec())
}

// CreateRawWithOpts posts the encrypted binary payload directly to /api/create/raw using application/octet-stream,
// eliminating client and server Base64 and JSON encoding overhead.
func CreateRawWithOpts(instanceURL string, secret Secret, opts CreateOpts) (string, time.Time, error) {
	ctx, cancel := context.WithTimeout(context.Background(), RequestTimeout)
	defer cancel()
	return CreateRawWithOptsContext(ctx, instanceURL, secret, opts)
}

// CreateRawWithOptsContext posts the encrypted binary payload to /api/create/raw under the given context.
func CreateRawWithOptsContext(ctx context.Context, instanceURL string, secret Secret, opts CreateOpts) (string, time.Time, error) {
	return executeCreate(ctx, instanceURL, secret, opts, rawCreateSpec())
}

func jsonCreateSpec() createSpec {
	return createSpec{buildBody: buildJSONCreateBody}
}

func rawCreateSpec() createSpec {
	fb := jsonCreateSpec()
	return createSpec{buildBody: buildRawCreateBody, fallback: &fb, singleRead: true}
}

func buildRawCreateBody(u *url.URL, data []byte, _ CreateOpts) (*url.URL, io.Reader, string, error) {
	return u.JoinPath("api", "create", "raw"), bytes.NewReader(data), "application/octet-stream", nil
}

func buildJSONCreateBody(u *url.URL, data []byte, opts CreateOpts) (*url.URL, io.Reader, string, error) {
	bodyPayload := struct {
		Reads  int    `json:"reads,omitempty"`
		Secret string `json:"secret"` //#nosec:G117 // This application works with secrets
	}{
		Reads:  opts.Reads,
		Secret: string(data),
	}
	buf := new(bytes.Buffer)
	if err := json.NewEncoder(buf).Encode(bodyPayload); err != nil { //#nosec:G117 // Encrypted ciphertext payload envelope
		return nil, nil, "", fmt.Errorf("encoding request payload: %w", err)
	}
	return u.JoinPath("api", "create"), buf, "application/json", nil
}

func buildCreateRequest(ctx context.Context, u *url.URL, data []byte, opts CreateOpts, buildBody bodyBuilderFn) (*http.Request, error) {
	createURL, bodyReader, contentType, err := buildBody(u, data, opts)
	if err != nil {
		return nil, err
	}

	if opts.ExpireIn > time.Second {
		createURL.RawQuery = url.Values{
			"expire": []string{strconv.Itoa(int(opts.ExpireIn / time.Second))},
		}.Encode()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, createURL.String(), bodyReader)
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", UserAgent)
	return req, nil
}

func executeCreate(ctx context.Context, instanceURL string, secret Secret, opts CreateOpts, spec createSpec) (string, time.Time, error) {
	if spec.singleRead && opts.Reads > 1 {
		return "", time.Time{}, fmt.Errorf("%w: raw creation only supports single-read secrets (reads <= 1)", ErrInvalidInput)
	}

	u, err := url.Parse(instanceURL)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("%w: parsing instance URL: %w", ErrInvalidURL, err)
	}

	pass, err := genPass()
	if err != nil {
		return "", time.Time{}, fmt.Errorf("generating password: %w", err)
	}

	data, err := secret.serialize(pass)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("serializing data: %w", err)
	}

	req, err := buildCreateRequest(ctx, u, data, opts, spec.buildBody)
	if err != nil {
		return "", time.Time{}, err
	}

	resp, err := HTTPClient.Do(req)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("%w: executing request: %w", ErrNetwork, err)
	}
	defer resp.Body.Close() //nolint:errcheck // possible leaked-fd, lib should not log, potential short-lived leak

	if resp.StatusCode != http.StatusCreated {
		// Fallback to standard JSON create if server does not support /api/create/raw (e.g. 404 Not Found)
		if spec.fallback != nil && resp.StatusCode == http.StatusNotFound {
			return executeCreate(ctx, instanceURL, secret, opts, *spec.fallback)
		}
		respBody, err := io.ReadAll(resp.Body)
		if err != nil {
			return "", time.Time{}, newHTTPStatusError("http error: status", resp.StatusCode, "")
		}
		return "", time.Time{}, newHTTPStatusError("http error: status", resp.StatusCode, string(respBody))
	}

	var res struct {
		ExpiresAt *time.Time `json:"expires_at"`
		SecretID  string     `json:"secret_id"`
	}

	if err = json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return "", time.Time{}, fmt.Errorf("decoding response payload: %w", err)
	}

	u.Fragment = strings.Join([]string{res.SecretID, pass}, "|")

	var expiresAt time.Time
	if res.ExpiresAt != nil {
		expiresAt = *res.ExpiresAt
	}

	return u.String(), expiresAt, nil
}

// Fetch retrieves a secret by its given URL using the default RequestTimeout.
func Fetch(secretURL string) (s Secret, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), RequestTimeout)
	defer cancel()
	return FetchWithContext(ctx, secretURL)
}

// FetchWithContext retrieves a secret by its given URL using the caller's context.
func FetchWithContext(ctx context.Context, secretURL string) (s Secret, err error) {
	return FetchWithKeyContext(ctx, secretURL, "")
}

// FetchWithKey retrieves a secret when the secret URL and decryption key
// are split for separate channel transmission (Dual-Channel Delivery).
func FetchWithKey(secretURL, decryptionKey string) (s Secret, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), RequestTimeout)
	defer cancel()
	return FetchWithKeyContext(ctx, secretURL, decryptionKey)
}

// FetchWithKeyContext retrieves a split-channel secret under the caller's context.
func FetchWithKeyContext(ctx context.Context, secretURL, decryptionKey string) (s Secret, err error) {
	u, err := url.Parse(secretURL)
	if err != nil {
		return s, fmt.Errorf("%w: parsing secret URL: %w", ErrInvalidURL, err)
	}

	fragment, err := url.QueryUnescape(u.Fragment)
	if err != nil {
		return s, fmt.Errorf("%w: unescaping fragment: %w", ErrInvalidURL, err)
	}
	fragmentParts := strings.SplitN(fragment, "|", 2)
	if fragmentParts[0] == "" {
		return s, fmt.Errorf("%w: missing secret ID in URL fragment", ErrInvalidURL)
	}

	key := decryptionKey
	if len(fragmentParts) > 1 && fragmentParts[1] != "" {
		key = fragmentParts[1]
	}

	if key == "" {
		return s, fmt.Errorf("%w: decryption key missing from URL fragment and parameter", ErrDecryptionFailed)
	}

	fetchURL := u.JoinPath("api", "get", url.PathEscape(fragmentParts[0])).String()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fetchURL, nil)
	if err != nil {
		return s, fmt.Errorf("%w: creating request: %w", ErrInvalidURL, err)
	}
	req.Header.Set("User-Agent", UserAgent)

	resp, err := HTTPClient.Do(req)
	if err != nil {
		return s, fmt.Errorf("%w: executing request: %w", ErrNetwork, err)
	}
	defer resp.Body.Close() //nolint:errcheck // possible leaked-fd, lib should not log, potential short-lived leak

	if resp.StatusCode != http.StatusOK {
		return s, newHTTPStatusError("unexpected HTTP status", resp.StatusCode, "")
	}

	var payload struct {
		Secret string `json:"secret"` //#nosec:G117 // This application works with secrets
	}

	if err = json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return s, fmt.Errorf("decoding response body: %w", err)
	}

	if err = s.read([]byte(payload.Secret), key); err != nil {
		return s, fmt.Errorf("%w: decoding secret: %w", ErrDecryptionFailed, err)
	}

	return s, nil
}

// SplitSecretURL splits a unified secret URL into a base URL (Channel A)
// and a separate decryption key (Channel B) for dual-channel transmission.
func SplitSecretURL(secretURL string) (baseURL, decryptionKey string, err error) {
	u, err := url.Parse(secretURL)
	if err != nil {
		return "", "", fmt.Errorf("parsing secret URL: %w", err)
	}

	fragment, err := url.QueryUnescape(u.Fragment)
	if err != nil {
		return "", "", fmt.Errorf("unescaping fragment: %w", err)
	}

	parts := strings.SplitN(fragment, "|", 2)
	if len(parts) < 2 {
		return "", "", fmt.Errorf("invalid secret URL format: missing decryption key fragment")
	}

	u.Fragment = parts[0]
	return u.String(), parts[1], nil
}

// GeneratePassword creates an unbiased cryptographically random alphanumeric password
// of the requested length using rejection sampling via crypto/rand.Int.
func GeneratePassword(length int) (string, error) {
	const charSet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	maxIdx := big.NewInt(int64(len(charSet)))
	pass := make([]byte, length)

	for i := range length {
		idx, err := rand.Int(rand.Reader, maxIdx)
		if err != nil {
			return "", fmt.Errorf("generating random password byte: %w", err)
		}
		pass[i] = charSet[idx.Int64()]
	}

	return string(pass), nil
}

func genPass() (string, error) {
	return GeneratePassword(PasswordLength)
}

// Burn sends a burn request to the server given the secret URL or base URL (#secret_id),
// immediately purging the secret from server storage regardless of allowed reads count.
func Burn(secretURL string) error {
	ctx, cancel := context.WithTimeout(context.Background(), RequestTimeout)
	defer cancel()
	return BurnWithContext(ctx, secretURL)
}

// BurnWithContext sends a burn request to the server using the caller's context.
func BurnWithContext(ctx context.Context, secretURL string) error {
	u, err := url.Parse(secretURL)
	if err != nil {
		return fmt.Errorf("%w: parsing secret URL: %w", ErrInvalidURL, err)
	}

	fragment, err := url.QueryUnescape(u.Fragment)
	if err != nil {
		return fmt.Errorf("%w: unescaping fragment: %w", ErrInvalidURL, err)
	}

	secretID, _, _ := strings.Cut(fragment, "|")
	if secretID == "" {
		return fmt.Errorf("%w: missing secret ID in secret URL", ErrInvalidURL)
	}

	burnURL := u.JoinPath(".", "api", "burn", url.PathEscape(secretID))
	burnURL.Fragment = ""
	burnURL.RawFragment = ""
	burnURL.RawQuery = ""

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, burnURL.String(), nil)
	if err != nil {
		return fmt.Errorf("%w: building request: %w", ErrInvalidURL, err)
	}
	req.Header.Set("User-Agent", UserAgent)

	resp, err := HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("%w: sending request: %w", ErrNetwork, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return newHTTPStatusError("unexpected HTTP status", resp.StatusCode, "")
	}

	return nil
}
