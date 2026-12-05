package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/edsilegxrepo/ots/pkg/client"
)

const storeFileMode = 0o600 // We assume the attached file to be a secret

var fetchCmd = &cobra.Command{
	Use:   "fetch <url>",
	Short: "Retrieves a secret from the instance by its URL",
	Long:  "",
	Args:  cobra.ExactArgs(1),
	RunE:  fetchRunE,
}

func init() {
	fetchCmd.Flags().String("file-dir", ".", "Where to put files attached to the secret")
	fetchCmd.Flags().String("key", "", "Separate decryption key for split-channel secret URLs")
	rootCmd.AddCommand(fetchCmd)
}

func sanitizeAttachmentBaseName(filename string) (string, error) {
	if strings.ContainsRune(filename, '\x00') {
		return "", fmt.Errorf("invalid attachment name %q", filename)
	}

	// Normalize Windows backslashes so traversal components are stripped on all OSes
	normalized := strings.ReplaceAll(filename, `\`, "/")
	base := path.Base(normalized)

	// Strip leading Windows drive prefix (e.g. "C:file.txt")
	if len(base) >= 2 && base[1] == ':' && ((base[0] >= 'A' && base[0] <= 'Z') || (base[0] >= 'a' && base[0] <= 'z')) {
		base = base[2:]
	}

	if slices.Contains([]string{"", ".", "..", "/", `\`}, base) {
		return "", fmt.Errorf("invalid attachment name %q", filename)
	}

	return base, nil
}

func assembleDownloadFileName(baseName string, iteration int) string {
	fileNameFragments := strings.SplitN(baseName, ".", 2)

	switch {
	case iteration == 0 && len(fileNameFragments) == 1:
		// We are in initial iteration and have no file extension
		return fileNameFragments[0]

	case iteration == 0:
		// Initial iteration, extension is present
		return strings.Join(fileNameFragments, ".")

	case len(fileNameFragments) == 1:
		// Later iteration and no extension
		return fmt.Sprintf("%s (%d)", fileNameFragments[0], iteration)

	default:
		// Later iteration, extension is present
		return fmt.Sprintf("%s (%d).%s", fileNameFragments[0], iteration, fileNameFragments[1])
	}
}

func checkDirWritable(dir string) error {
	f, err := os.CreateTemp(dir, ".ots-cli-*.tmp")
	if err != nil {
		return fmt.Errorf("writing tmp-file: %w", err)
	}
	tmpName := f.Name()
	defer os.Remove(tmpName) //nolint:errcheck // We don't really care
	if err := f.Close(); err != nil {
		return fmt.Errorf("closing tmp-file: %w", err)
	}

	return nil
}

func fetchRunE(cmd *cobra.Command, args []string) error {
	cmd.SilenceUsage = true

	httpClient, err := constructHTTPClient(cmd)
	if err != nil {
		return fmt.Errorf("constructing HTTP client: %w", err)
	}
	client.HTTPClient = httpClient

	fileDir, err := cmd.Flags().GetString("file-dir")
	if err != nil {
		return fmt.Errorf("getting file-dir parameter: %w", err)
	}

	// First lets check whether we potentially can write files
	if err := checkDirWritable(fileDir); err != nil {
		return fmt.Errorf("checking for directory write: %w", err)
	}

	decryptionKey, _ := cmd.Flags().GetString("key")

	cliLogger.Info("fetching secret...")
	var secret client.Secret
	if decryptionKey != "" {
		secret, err = client.FetchWithKey(args[0], decryptionKey)
	} else {
		secret, err = client.Fetch(args[0])
	}
	if err != nil {
		return fmt.Errorf("fetching secret: %w", err)
	}

	for _, f := range secret.Attachments {
		baseName, nameErr := sanitizeAttachmentBaseName(f.Name)
		if nameErr != nil {
			baseName = "<invalid>"
		}
		cliLogger.Info("storing file...", "file", baseName)
		if err = storeAttachment(fileDir, f); err != nil {
			return fmt.Errorf("saving file to disk: %w", err)
		}
	}

	fmt.Println(secret.Secret) //nolint:forbidigo // Output intended for STDOUT

	return nil
}

func storeAttachment(dir string, f client.SecretAttachment) error {
	baseName, err := sanitizeAttachmentBaseName(f.Name)
	if err != nil {
		return err
	}

	// Confine all attachment writes within dir using OS-enforced root opening
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("opening target directory: %w", err)
	}
	defer root.Close() //nolint:errcheck // Best-effort directory root cleanup

	for i := 0; ; i++ {
		candidate := assembleDownloadFileName(baseName, i)
		file, err := root.OpenFile(candidate, os.O_CREATE|os.O_EXCL|os.O_WRONLY, storeFileMode)
		if err != nil {
			if errors.Is(err, fs.ErrExist) {
				if info, lerr := root.Lstat(candidate); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
					return fmt.Errorf("creating file %q: refusing symlink collision", candidate)
				}
				continue
			}
			return fmt.Errorf("creating file %q: %w", candidate, err)
		}

		_, writeErr := file.Write(f.Content)
		closeErr := file.Close()
		if writeErr != nil {
			return fmt.Errorf("writing file %q: %w", candidate, writeErr)
		}
		if closeErr != nil {
			return fmt.Errorf("closing file %q: %w", candidate, closeErr)
		}
		return nil
	}
}
