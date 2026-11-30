package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/edsilegxrepo/ots/pkg/customization"
)

const (
	otsGCM1OverheadBytes   = 51
	otsGCM1SizePad         = 2
	base64InputGroupBytes  = 3
	base64OutputGroupBytes = 4
)

var (
	// ErrAttachmentsDisabled signalizes the instance has attachments
	// disabled but the checked secret contains attachments
	ErrAttachmentsDisabled = errors.New("attachments are disabled on this instance")
	// ErrAttachmentsTooLarge signalizes the size of the attached files
	// exceeds the configured maximum size of the given instance
	ErrAttachmentsTooLarge = errors.New("attachment size exceeds allowed size")
	// ErrSecretTooLarge signalizes the serialized secret payload exceeds
	// the instance's configured maxSecretSize limit.
	ErrSecretTooLarge = errors.New("secret size exceeds maximum allowed size")
	// ErrAttachmentTypeNotAllowed signalizes any file does not match
	// the allowed extensions / mime types
	ErrAttachmentTypeNotAllowed = errors.New("attachment type is not allowed")

	errSettingsNotFound = errors.New("settings not found")
)

// SanityCheck fetches the instance settings and validates the secret
// against those settings (matching file size, disabled attachments,
// allowed file types, ...).
func SanityCheck(instanceURL string, secret Secret) error {
	ctx, cancel := context.WithTimeout(context.Background(), RequestTimeout)
	defer cancel()
	return SanityCheckWithContext(ctx, instanceURL, secret)
}

// SanityCheckWithContext validates the secret against instance settings using the caller's context.
func SanityCheckWithContext(ctx context.Context, instanceURL string, secret Secret) error {
	cust, err := LoadSettingsWithContext(ctx, instanceURL)
	if err != nil {
		if errors.Is(err, errSettingsNotFound) {
			// Sanity check is not possible when the API endpoint is not
			// supported, therefore we ignore this.
			return nil
		}
		return fmt.Errorf("fetching settings: %w", err)
	}

	// Check whether attachments are allowed at all
	if cust.DisableFileAttachment && len(secret.Attachments) > 0 {
		return ErrAttachmentsDisabled
	}

	// Check whether attachments are too large
	var totalAttachmentSize int64
	for _, a := range secret.Attachments {
		totalAttachmentSize += int64(len(a.Content))
	}
	if cust.MaxAttachmentSizeTotal > 0 && totalAttachmentSize > cust.MaxAttachmentSizeTotal {
		return ErrAttachmentsTooLarge
	}

	// Check for allowed types
	if cust.AcceptedFileTypes != "" {
		allowedExts := cust.ResolvedAcceptedExtensions
		if len(allowedExts) == 0 {
			allowedExts = customization.ExpandAcceptedFileTypes(cust.AcceptedFileTypes, nil)
		}
		for _, a := range secret.Attachments {
			if !customization.IsFilenameAllowed(a.Name, allowedExts) {
				return ErrAttachmentTypeNotAllowed
			}
		}
	}

	// Check whether serialized secret payload fits within server maxSecretSize
	if cust.MaxSecretSize > 0 {
		rawPayload, serErr := secret.serialize("")
		if serErr != nil {
			return fmt.Errorf("serializing secret for size check: %w", serErr)
		}
		// Estimate OTSGCM1 (51B overhead: 7B header + 16B salt + 12B nonce + 16B tag) + Base64 expansion.
		estimatedLen := ((int64(len(rawPayload)) + otsGCM1OverheadBytes + otsGCM1SizePad) / base64InputGroupBytes) * base64OutputGroupBytes
		if estimatedLen > cust.MaxSecretSize {
			return ErrSecretTooLarge
		}
	}

	return nil
}

// LoadSettings fetches and returns the customization settings from an OTS instance.
func LoadSettings(instanceURL string) (c customization.Customize, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), RequestTimeout)
	defer cancel()
	return LoadSettingsWithContext(ctx, instanceURL)
}

// LoadSettingsWithContext fetches the customization settings under the caller's context.
func LoadSettingsWithContext(ctx context.Context, instanceURL string) (c customization.Customize, err error) {
	u, err := url.Parse(instanceURL)
	if err != nil {
		return c, fmt.Errorf("%w: parsing instance URL: %w", ErrInvalidURL, err)
	}

	createURL := u.JoinPath("api", "settings")

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, createURL.String(), nil)
	if err != nil {
		return c, fmt.Errorf("%w: creating request: %w", ErrInvalidURL, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", UserAgent)

	resp, err := HTTPClient.Do(req)
	if err != nil {
		return c, fmt.Errorf("%w: executing request: %w", ErrNetwork, err)
	}
	defer resp.Body.Close() //nolint:errcheck // possible leaked-fd, lib should not log, potential short-lived leak

	if resp.StatusCode == http.StatusNotFound {
		return c, errSettingsNotFound
	}

	if resp.StatusCode != http.StatusOK {
		respBody, err := io.ReadAll(resp.Body)
		if err != nil {
			return c, newHTTPStatusError("unexpected HTTP status", resp.StatusCode, "")
		}
		return c, newHTTPStatusError("unexpected HTTP status", resp.StatusCode, fmt.Sprintf("(%s)", respBody))
	}

	if err = json.NewDecoder(resp.Body).Decode(&c); err != nil {
		return c, fmt.Errorf("decoding response: %w", err)
	}

	return c, nil
}
