// The OTS Command Line Interface Entrypoint
//
// Objectives:
// - Provides a lightweight command line utility for interacting with OTS secret sharing instances.
// - Supports secret creation, fetching, burning, user provisioning, and instance inspection.
// - Returns granular exit codes for automated CI/CD pipeline diagnostics.
//
// Core Components:
// - main: CLI entrypoint evaluating Cobra command execution errors and mapping them to granular exit codes.
// - Exit Codes: ExitSuccess (0), ExitGeneralError (1), ExitInvalidArgs (2), ExitNetworkError (3), ExitSecretNotFound (4), ExitDecryptionFailed/ExitAuthError (5), ExitFileIOError (6), ExitQuotaError (7).
//
// Data Flow:
// 1. User executes `ots-cli <command>` -> Cobra parses flags and positional arguments.
// 2. Invokes Go Client SDK (`pkg/client`) -> Communicates via REST API to OTS server.
// 3. Output rendered to stdout/stderr -> Process terminates with exit code.
package main

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"os/signal"
	"syscall"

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
	ExitAuthError        = 5
	ExitFileIOError      = 6
	ExitQuotaError       = 7
)

var version = "dev"

// mapExitCode maps typed client/storage/filesystem errors to standardized diagnostic CLI exit codes (0..7).
func mapExitCode(err error) int {
	if err == nil {
		return ExitSuccess
	}

	switch {
	case errors.Is(err, storage.ErrSecretNotFound), errors.Is(err, client.ErrSecretNotFound):
		return ExitSecretNotFound
	case errors.Is(err, client.ErrDecryptionFailed),
		errors.Is(err, client.ErrUnauthorized),
		errors.Is(err, client.ErrForbidden):
		return ExitAuthError
	case errors.Is(err, client.ErrInvalidURL),
		errors.Is(err, client.ErrInvalidInput),
		errors.Is(err, client.ErrAttachmentsDisabled),
		errors.Is(err, client.ErrAttachmentsTooLarge),
		errors.Is(err, client.ErrAttachmentTypeNotAllowed):
		return ExitInvalidArgs
	case errors.Is(err, client.ErrNetwork):
		return ExitNetworkError
	case isFileIOError(err):
		return ExitFileIOError
	case errors.Is(err, client.ErrRateLimited),
		errors.Is(err, client.ErrPayloadTooLarge),
		errors.Is(err, client.ErrSecretTooLarge),
		errors.Is(err, client.ErrStorageFull):
		return ExitQuotaError
	default:
		return ExitGeneralError
	}
}

func isFileIOError(err error) bool {
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
		return true
	}
	if _, ok := errors.AsType[*fs.PathError](err); ok {
		return true
	}
	_, ok := errors.AsType[*os.LinkError](err)
	return ok
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := rootCmd.ExecuteContext(ctx)
	stop()
	if err != nil {
		os.Exit(mapExitCode(err))
	}
}
