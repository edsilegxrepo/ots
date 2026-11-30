package main

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/sirupsen/logrus"
	"github.com/spf13/cobra"

	"github.com/edsilegxrepo/ots/pkg/client"
)

var burnCmd = &cobra.Command{
	Use:     "burn <url>",
	Aliases: []string{"destroy", "expire"},
	Short:   "Permanently burns/destroys a secret from the OTS instance without reading its contents",
	Example: `  ots-cli burn http://127.0.0.1:3000/#secret-id|secret-key`,
	Args:    cobra.ExactArgs(1),
	RunE:    burnRunE,
}

func init() {
	registerHTTPAuthFlags(burnCmd)
	rootCmd.AddCommand(burnCmd)
}

func redactSecretURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		if base, _, ok := strings.Cut(rawURL, "#"); ok {
			return base
		}
		return "<redacted>"
	}
	u.Fragment = ""
	u.RawFragment = ""
	u.RawQuery = ""
	return u.String()
}

func burnRunE(cmd *cobra.Command, args []string) error {
	cmd.SilenceUsage = true
	secretURL := args[0]

	logrus.WithField("url", redactSecretURL(secretURL)).Info("burning/destroying secret...")

	var err error
	if client.HTTPClient, err = constructHTTPClient(cmd); err != nil {
		return fmt.Errorf("constructing HTTP client: %w", err)
	}

	if err := client.Burn(secretURL); err != nil {
		return fmt.Errorf("burning secret: %w", err)
	}

	logrus.Info("secret permanently burned from OTS instance")
	fmt.Println("Secret permanently burned.") //nolint:forbidigo // Output intended for STDOUT

	return nil
}
