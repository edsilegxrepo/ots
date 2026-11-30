package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/sirupsen/logrus"
	"github.com/spf13/cobra"

	"github.com/edsilegxrepo/ots/pkg/client"
)

var infoCmd = &cobra.Command{
	Use:     "info [instance]",
	Aliases: []string{"settings", "status"},
	Short:   "Display server settings, limits, and allowed file extensions for an OTS instance",
	Example: `  ots-cli info
  ots-cli info http://127.0.0.1:3000/
  ots-cli info --json`,
	Args: cobra.MaximumNArgs(1),
	RunE: infoRunE,
}

func init() {
	defaultInstance := "http://127.0.0.1:3000/"
	if inst := os.Getenv("OTS_INSTANCE"); inst != "" {
		defaultInstance = inst
	}

	infoCmd.Flags().String("instance", defaultInstance, "Instance to query settings for")
	infoCmd.Flags().Bool("json", false, "Output settings in JSON format")
	rootCmd.AddCommand(infoCmd)
}

func infoRunE(cmd *cobra.Command, args []string) error {
	cmd.SilenceUsage = true

	httpClient, err := constructHTTPClient(cmd)
	if err != nil {
		return fmt.Errorf("constructing HTTP client: %w", err)
	}
	client.HTTPClient = httpClient

	instanceURL, _ := cmd.Flags().GetString("instance")
	if len(args) > 0 && args[0] != "" {
		instanceURL = args[0]
	}

	jsonOutput, _ := cmd.Flags().GetBool("json")

	logrus.WithField("instance", instanceURL).Info("fetching server settings...")
	settings, err := client.LoadSettings(instanceURL)
	if err != nil {
		return fmt.Errorf("loading settings for %s: %w", instanceURL, err)
	}

	if jsonOutput {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(settings); err != nil {
			return fmt.Errorf("encoding settings JSON: %w", err)
		}
		return nil
	}

	title := settings.AppTitle
	if title == "" {
		title = "One-Time-Secret (OTS)"
	}

	out := cmd.OutOrStdout()
	_, _ = fmt.Fprintln(out, "=========================================================================")
	_, _ = fmt.Fprintf(out, " OTS INSTANCE INFORMATION (%s)\n", instanceURL)
	_, _ = fmt.Fprintln(out, "=========================================================================")
	_, _ = fmt.Fprintf(out, " App Title                 : %s\n", title)
	_, _ = fmt.Fprintf(out, " Attachments Enabled       : %t\n", !settings.DisableFileAttachment)
	_, _ = fmt.Fprintf(out, " Max Attachment Size Total : %d bytes\n", settings.MaxAttachmentSizeTotal)
	_, _ = fmt.Fprintf(out, " Max Secret Reads          : %d\n", settings.MaxSecretReads)

	exts := settings.ResolvedAcceptedExtensions
	if len(exts) == 0 && settings.AcceptedFileTypes != "" {
		exts = []string{settings.AcceptedFileTypes}
	}
	if len(exts) == 0 {
		_, _ = fmt.Fprintf(out, " Allowed File Extensions   : ALL (*)\n")
	} else {
		_, _ = fmt.Fprintf(out, " Allowed File Extensions   : %s\n", strings.Join(exts, ", "))
	}
	_, _ = fmt.Fprintln(out, "=========================================================================")

	return nil
}
