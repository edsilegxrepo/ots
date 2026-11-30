package main

import (
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/edsilegxrepo/ots/pkg/client"
)

var (
	cliLogger = slog.New(slog.DiscardHandler)

	rootCmd = &cobra.Command{
		Short:             "Utility to interact with encrypted secrets in an OTS instance",
		PersistentPreRunE: rootPersistentPreRunE,
	}
)

func init() {
	rootCmd.PersistentFlags().String("log-level", "info", "Level to use for logging (trace, debug, info, warn, error, fatal)")
	rootCmd.PersistentFlags().Duration("timeout", 0, "HTTP request timeout for communicating with OTS instance (e.g. 15s, 1m)")
	rootCmd.PersistentFlags().StringSliceP("header", "H", nil, "Headers to include in the request (i.e. 'Authorization: Token ...')")
	rootCmd.PersistentFlags().StringP("user", "u", "", "Username / Password for basic auth, specified as 'user:pass'")
}

func parseLogLevel(level string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug", "trace":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error", "fatal", "panic":
		return slog.LevelError, nil
	default:
		return 0, fmt.Errorf("not a valid log level: %q", level)
	}
}

func rootPersistentPreRunE(cmd *cobra.Command, _ []string) error {
	sll, err := cmd.PersistentFlags().GetString("log-level")
	if err != nil {
		sll = "info"
	}

	ll, err := parseLogLevel(sll)
	if err != nil {
		return fmt.Errorf("parsing log-level: %w", err)
	}

	cliLogger = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: ll}))

	timeout, err := cmd.PersistentFlags().GetDuration("timeout")
	if err == nil && timeout > 0 {
		client.RequestTimeout = timeout
	}

	client.Logger = cliLogger

	return nil
}
