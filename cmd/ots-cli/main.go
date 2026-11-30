// The OTS Command Line Interface Entrypoint
//
// Objectives:
// - Provides a lightweight command line utility for interacting with OTS secret sharing instances.
// - Supports secret creation, fetching, burning, user provisioning, and instance inspection.
// - Returns granular exit codes for automated CI/CD pipeline diagnostics.
//
// Core Components:
// - main: CLI entrypoint evaluating Cobra command execution errors and mapping them to granular exit codes.
// - Exit Codes: ExitSuccess (0), ExitGeneralError (1), ExitInvalidArgs (2), ExitNetworkError (3), ExitSecretNotFound (4), ExitDecryptionFailed (5).
//
// Data Flow:
// 1. User executes `ots-cli <command>` -> Cobra parses flags and positional arguments.
// 2. Invokes Go Client SDK (`pkg/client`) -> Communicates via REST API to OTS server.
// 3. Output rendered to stdout/stderr -> Process terminates with exit code.
package main

import (
	"errors"
	"os"

	"github.com/edsilegxrepo/ots/pkg/client"
	"github.com/edsilegxrepo/ots/pkg/storage"
)

const (
	ExitSuccess          = 0
	ExitGeneralError     = 1
	ExitInvalidArgs      = 2
	ExitNetworkError     = 3
	ExitSecretNotFound   = 4
	ExitDecryptionFailed = 5
	ExitAuthError        = 6
	ExitQuotaError       = 7
)

var version = "dev"

// mapExitCode maps typed client/storage errors to standardized diagnostic CLI exit codes (0..7).
func mapExitCode(err error) int {
	if err == nil {
		return ExitSuccess
	}

	switch {
	case errors.Is(err, storage.ErrSecretNotFound), errors.Is(err, client.ErrSecretNotFound):
		return ExitSecretNotFound
	case errors.Is(err, client.ErrDecryptionFailed):
		return ExitDecryptionFailed
	case errors.Is(err, client.ErrInvalidURL),
		errors.Is(err, client.ErrAttachmentsDisabled),
		errors.Is(err, client.ErrAttachmentsTooLarge),
		errors.Is(err, client.ErrAttachmentTypeNotAllowed):
		return ExitInvalidArgs
	case errors.Is(err, client.ErrNetwork):
		return ExitNetworkError
	case errors.Is(err, client.ErrUnauthorized), errors.Is(err, client.ErrForbidden):
		return ExitAuthError
	case errors.Is(err, client.ErrRateLimited),
		errors.Is(err, client.ErrPayloadTooLarge),
		errors.Is(err, client.ErrStorageFull):
		return ExitQuotaError
	default:
		return ExitGeneralError
	}
}

func main() {
	if err := rootCmd.Execute(); err != nil {
		os.Exit(mapExitCode(err))
	}
}
