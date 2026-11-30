package client

import (
	"errors"
	"fmt"
	"net/http"
)

// HTTPStatusError represents a non-2xx HTTP response from the OTS API while
// unwrapping to a corresponding typed sentinel error when applicable.
type HTTPStatusError struct {
	Prefix     string
	StatusCode int
	Body       string
	Sentinel   error
}

var (
	// ErrInvalidURL indicates a malformed instance or secret URL or missing URL fragment components.
	ErrInvalidURL = errors.New("invalid URL")
	// ErrInvalidInput indicates invalid caller parameters such as unsupported raw-creation read counts.
	ErrInvalidInput = errors.New("invalid input")
	// ErrNetwork indicates a transport, DNS, TLS, or timeout failure talking to the OTS server.
	ErrNetwork = errors.New("network request failed")
	// ErrSecretNotFound indicates the secret or endpoint returned HTTP 404 Not Found.
	ErrSecretNotFound = errors.New("secret not found")
	// ErrUnauthorized indicates authentication is required or failed (HTTP 401).
	ErrUnauthorized = errors.New("unauthorized")
	// ErrForbidden indicates caller identity lacks permission (HTTP 403).
	ErrForbidden = errors.New("forbidden")
	// ErrRateLimited indicates the server rejected the request due to rate limiting (HTTP 429).
	ErrRateLimited = errors.New("rate limit exceeded")
	// ErrPayloadTooLarge indicates the payload exceeded max allowed request size (HTTP 413).
	ErrPayloadTooLarge = errors.New("payload too large")
	// ErrStorageFull indicates instance total storage capacity has been exhausted (HTTP 507).
	ErrStorageFull = errors.New("storage capacity exceeded")
)

func (e *HTTPStatusError) Error() string {
	prefix := e.Prefix
	if prefix == "" {
		prefix = "unexpected HTTP status"
	}
	if e.Body != "" {
		return fmt.Sprintf("%s %d: %s", prefix, e.StatusCode, e.Body)
	}
	return fmt.Sprintf("%s %d", prefix, e.StatusCode)
}

func (e *HTTPStatusError) Unwrap() error {
	return e.Sentinel
}

func newHTTPStatusError(prefix string, status int, body string) error {
	var sentinel error
	switch status {
	case http.StatusNotFound:
		sentinel = ErrSecretNotFound
	case http.StatusUnauthorized:
		sentinel = ErrUnauthorized
	case http.StatusForbidden:
		sentinel = ErrForbidden
	case http.StatusTooManyRequests:
		sentinel = ErrRateLimited
	case http.StatusRequestEntityTooLarge:
		sentinel = ErrPayloadTooLarge
	case http.StatusInsufficientStorage:
		sentinel = ErrStorageFull
	}
	return &HTTPStatusError{
		Prefix:     prefix,
		StatusCode: status,
		Body:       body,
		Sentinel:   sentinel,
	}
}
