package main

import (
	"bytes"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/edsilegxrepo/ots/pkg/auth"
	"github.com/edsilegxrepo/ots/pkg/client"
)

const (
	generatedUserPassLength = 32
	asciiDEL                = 0x7f
)

var (
	userCmd = &cobra.Command{
		Use:   "user",
		Short: "Manage local user accounts and IAM role mappings",
	}

	userAddCmd = &cobra.Command{
		Use:   "add",
		Short: "Provision a new user account in users.yaml",
		RunE:  runUserAdd,
	}

	userListCmd = &cobra.Command{
		Use:   "list",
		Short: "List all provisioned user accounts",
		RunE:  runUserList,
	}

	userDisableCmd = &cobra.Command{
		Use:   "disable",
		Short: "Disable a user account",
		RunE:  runUserDisable,
	}

	userDeleteCmd = &cobra.Command{
		Use:   "delete",
		Short: "Delete a user account from users.yaml",
		RunE:  runUserDelete,
	}

	userHashPasswordCmd = &cobra.Command{
		Use:   "hash-password",
		Short: "Generate an OWASP Argon2id password hash",
		RunE:  runUserHashPassword,
	}
)

func init() {
	rootCmd.AddCommand(userCmd)

	userCmd.AddCommand(userAddCmd)
	userCmd.AddCommand(userListCmd)
	userCmd.AddCommand(userDisableCmd)
	userCmd.AddCommand(userDeleteCmd)
	userCmd.AddCommand(userHashPasswordCmd)

	// User Add Flags
	userAddCmd.Flags().String("username", "", "Username for the new account (required)")
	userAddCmd.Flags().String("email", "", "Email address for the user")
	userAddCmd.Flags().String("groups", "", "Comma-separated list of RBAC groups (e.g. 'DevOps,OTS-Creators')")
	userAddCmd.Flags().String("provider", "local", "Authentication provider ('local', 'oidc', 'ldap', or 'forwardauth')")
	userAddCmd.Flags().String("users-file", "/etc/ots/users.yaml", "Path to users.yaml file")
	userAddCmd.Flags().Bool("password-stdin", false, "Read explicit password from STDIN")
	userAddCmd.Flags().Bool("create-ots-link", false, "Generate single-use OTS secret link containing onboarding credentials")
	userAddCmd.Flags().String("ots-url", "http://127.0.0.1:3000", "OTS server instance URL for creating secret link")

	_ = userAddCmd.MarkFlagRequired("username")

	// User List Flags
	userListCmd.Flags().String("users-file", "/etc/ots/users.yaml", "Path to users.yaml file")

	// User Disable Flags
	userDisableCmd.Flags().String("username", "", "Username to disable (required)")
	userDisableCmd.Flags().String("users-file", "/etc/ots/users.yaml", "Path to users.yaml file")
	_ = userDisableCmd.MarkFlagRequired("username")

	// User Delete Flags
	userDeleteCmd.Flags().String("username", "", "Username to delete (required)")
	userDeleteCmd.Flags().String("users-file", "/etc/ots/users.yaml", "Path to users.yaml file")
	_ = userDeleteCmd.MarkFlagRequired("username")

	// User Hash-Password Flags
	userHashPasswordCmd.Flags().Bool("password-stdin", false, "Read password non-interactively from STDIN")
}

func runUserAdd(cmd *cobra.Command, _ []string) error {
	username, _ := cmd.Flags().GetString("username")
	email, _ := cmd.Flags().GetString("email")
	groupsStr, _ := cmd.Flags().GetString("groups")
	providerRaw, _ := cmd.Flags().GetString("provider")
	usersFile, _ := cmd.Flags().GetString("users-file")
	passwordStdin, _ := cmd.Flags().GetBool("password-stdin")
	createOTSLink, _ := cmd.Flags().GetBool("create-ots-link")
	otsURL, _ := cmd.Flags().GetString("ots-url")

	provider, err := validateUserAddProvider(username, providerRaw)
	if err != nil {
		return err
	}
	if passwordStdin && provider != "local" {
		return fmt.Errorf("--password-stdin is only permitted when --provider is 'local' (got %q)", provider)
	}
	groups := parseUserGroups(groupsStr)

	var passwordReader io.Reader
	if passwordStdin {
		passwordReader = os.Stdin
	}
	password, hash, err := resolveUserCredentials(provider, passwordReader)
	if err != nil {
		return err
	}

	la, err := auth.NewLocalAuthenticator(usersFile)
	if err != nil {
		return fmt.Errorf("failed to load user authenticator: %w", err)
	}

	record := auth.UserRecord{
		Username:  username,
		Provider:  provider,
		Hash:      hash,
		Email:     email,
		Groups:    groups,
		Disabled:  false,
		CreatedAt: time.Now(),
	}

	if err := la.UpdateUsers(func(dir auth.UserDirectory) (auth.UserDirectory, error) {
		return auth.UpsertUser(dir, record), nil
	}); err != nil {
		return fmt.Errorf("failed to save users file '%s': %w", usersFile, err)
	}

	out := cmd.OutOrStdout()
	_, _ = fmt.Fprintf(out, "=========================================================================\n")
	_, _ = fmt.Fprintf(out, " SUCCESS: User '%s' provisioned in %s\n", username, usersFile)
	_, _ = fmt.Fprintf(out, "=========================================================================\n")
	if provider == "local" && password != "" {
		if createOTSLink {
			return renderProvisionedOTSLink(cmd, out, username, password, otsURL)
		}
		renderProvisionedPlainPassword(out, username, password)
	}

	return nil
}

func validateUserAddProvider(username, provider string) (string, error) {
	if !isValidCLIUsername(username) {
		return "", fmt.Errorf("invalid username %q: must be non-empty and must not contain colons, whitespace, or control characters", username)
	}
	normalized := strings.ToLower(strings.TrimSpace(provider))
	if normalized == "" {
		normalized = "local"
	}
	switch normalized {
	case "local", "forwardauth", "oidc", "ldap":
	default:
		return "", fmt.Errorf("invalid provider %q: must be 'local', 'oidc', 'ldap', or 'forwardauth'", normalized)
	}
	return normalized, nil
}

func parseUserGroups(groupsStr string) []string {
	var groups []string
	if groupsStr == "" {
		return nil
	}
	for g := range strings.SplitSeq(groupsStr, ",") {
		if clean := strings.TrimSpace(g); clean != "" {
			groups = append(groups, clean)
		}
	}
	return groups
}

func isValidCLIUsername(username string) bool {
	if username == "" {
		return false
	}
	for _, r := range username {
		if r == ':' || r <= ' ' || r == asciiDEL {
			return false
		}
	}
	return true
}

func resolveUserCredentials(provider string, passwordReader io.Reader) (password, hash string, err error) {
	if provider != "local" {
		return "", "", nil
	}
	if passwordReader != nil {
		inputBytes, err := io.ReadAll(passwordReader)
		if err != nil {
			return "", "", fmt.Errorf("failed to read password from stdin: %w", err)
		}
		password = strings.TrimRight(string(inputBytes), "\r\n")
		if password == "" {
			return "", "", fmt.Errorf("password read from stdin was empty")
		}
	} else {
		password, err = client.GeneratePassword(generatedUserPassLength)
		if err != nil {
			return "", "", fmt.Errorf("failed to generate random password: %w", err)
		}
	}

	hash, err = auth.HashPassword(password)
	if err != nil {
		return "", "", fmt.Errorf("failed to hash password: %w", err)
	}
	return password, hash, nil
}

func renderProvisionedOTSLink(cmd *cobra.Command, out io.Writer, username, password, otsURL string) error {
	httpClient, err := constructHTTPClient(cmd)
	if err != nil {
		return fmt.Errorf("configuring HTTP client: %w", err)
	}
	client.HTTPClient = httpClient

	onboardingText := fmt.Sprintf("Hello %s,\nYour OTS account has been created.\nUsername: %s\nPassword: %s", username, username, password)
	secretURL, expiresAt, err := client.Create(otsURL, client.Secret{Secret: onboardingText}, 0)
	if err != nil {
		return fmt.Errorf("creating OTS onboarding link: %w", err)
	}
	_, _ = fmt.Fprintf(out, " Single-Use OTS Secret Link Generated (Expires: %s):\n", expiresAt.Format(time.RFC3339))
	_, _ = fmt.Fprintf(out, " %s\n", secretURL)
	_, _ = fmt.Fprintf(out, " (Share this single-use link with %s. It burns after one read!)\n", username)
	_, _ = fmt.Fprintf(out, "-------------------------------------------------------------------------\n")
	return nil
}

func renderProvisionedPlainPassword(out io.Writer, username, password string) {
	_, _ = fmt.Fprintf(out, " Generated Password:  %s\n", password)
	_, _ = fmt.Fprintf(out, "-------------------------------------------------------------------------\n")
	_, _ = fmt.Fprintf(out, " ONBOARDING MESSAGE TEMPLATE:\n")
	_, _ = fmt.Fprintf(out, " Hello %s,\n", username)
	_, _ = fmt.Fprintf(out, " Your OTS account has been created.\n")
	_, _ = fmt.Fprintf(out, " Username: %s\n", username)
	_, _ = fmt.Fprintf(out, " Password: %s\n", password)
	_, _ = fmt.Fprintf(out, "-------------------------------------------------------------------------\n")
}

func runUserList(cmd *cobra.Command, _ []string) error {
	usersFile, _ := cmd.Flags().GetString("users-file")

	la, err := auth.NewLocalAuthenticator(usersFile)
	if err != nil {
		return fmt.Errorf("failed to load user authenticator: %w", err)
	}

	out := cmd.OutOrStdout()
	users := la.ListUsers()
	_, _ = fmt.Fprintf(out, "=========================================================================\n")
	_, _ = fmt.Fprintf(out, " PROVISIONED USERS (%s)\n", usersFile)
	_, _ = fmt.Fprintf(out, "=========================================================================\n")
	if len(users) == 0 {
		_, _ = fmt.Fprintln(out, " (No user accounts found)")
		return nil
	}

	for _, u := range users {
		status := "Active"
		if u.Disabled {
			status = "Disabled"
		}
		_, _ = fmt.Fprintf(out, " Username: %s | Provider: %s | Status: %s | Groups: [%s]\n",
			u.Username, u.Provider, status, strings.Join(u.Groups, ", "))
	}
	_, _ = fmt.Fprintf(out, "=========================================================================\n")

	return nil
}

func runUserDisable(cmd *cobra.Command, _ []string) error {
	username, _ := cmd.Flags().GetString("username")
	usersFile, _ := cmd.Flags().GetString("users-file")

	la, err := auth.NewLocalAuthenticator(usersFile)
	if err != nil {
		return fmt.Errorf("failed to load user authenticator: %w", err)
	}

	if err := la.UpdateUsers(func(dir auth.UserDirectory) (auth.UserDirectory, error) {
		for i, u := range dir.Users {
			if strings.EqualFold(u.Username, username) {
				dir.Users[i].Disabled = true
				return dir, nil
			}
		}
		return dir, fmt.Errorf("user '%s' not found", username)
	}); err != nil {
		return fmt.Errorf("disabling user %q: %w", username, err)
	}

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "User '%s' has been disabled.\n", username)
	return nil
}

func runUserDelete(cmd *cobra.Command, _ []string) error {
	username, _ := cmd.Flags().GetString("username")
	usersFile, _ := cmd.Flags().GetString("users-file")

	la, err := auth.NewLocalAuthenticator(usersFile)
	if err != nil {
		return fmt.Errorf("failed to load user authenticator: %w", err)
	}

	if err := la.DeleteUser(username); err != nil {
		return fmt.Errorf("failed to delete user '%s': %w", username, err)
	}

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "User '%s' deleted successfully.\n", username)
	return nil
}

func runUserHashPassword(cmd *cobra.Command, _ []string) error {
	passwordStdin, _ := cmd.Flags().GetBool("password-stdin")
	password, err := readPasswordForHashing(cmd, passwordStdin)
	if err != nil {
		return err
	}

	hash, err := auth.HashPassword(password)
	if err != nil {
		return fmt.Errorf("failed to generate Argon2id hash: %w", err)
	}

	_, _ = fmt.Fprintln(cmd.OutOrStdout(), hash)
	return nil
}

func readPasswordForHashing(cmd *cobra.Command, forceStdin bool) (string, error) {
	fd := os.Stdin.Fd()
	isTTY := !forceStdin && cmd.InOrStdin() == os.Stdin && fd <= math.MaxInt && term.IsTerminal(int(fd))
	if !isTTY {
		raw, err := io.ReadAll(cmd.InOrStdin())
		if err != nil {
			return "", fmt.Errorf("reading password from stdin: %w", err)
		}
		pw := strings.TrimRight(string(raw), "\r\n")
		if pw == "" {
			return "", fmt.Errorf("password input was empty")
		}
		return pw, nil
	}

	errOut := cmd.ErrOrStderr()
	_, _ = fmt.Fprint(errOut, "Enter Password: ")
	passBytes, err := term.ReadPassword(int(fd))
	_, _ = fmt.Fprintln(errOut)
	if err != nil {
		return "", fmt.Errorf("reading interactive password: %w", err)
	}

	_, _ = fmt.Fprint(errOut, "Confirm Password: ")
	confirmBytes, err := term.ReadPassword(int(fd))
	_, _ = fmt.Fprintln(errOut)
	if err != nil {
		return "", fmt.Errorf("reading password confirmation: %w", err)
	}

	if !bytes.Equal(passBytes, confirmBytes) {
		return "", fmt.Errorf("passwords do not match")
	}
	if len(passBytes) == 0 {
		return "", fmt.Errorf("password cannot be empty")
	}
	return string(passBytes), nil
}
