package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/edsilegxrepo/ots/pkg/auth"
)

func TestUserCLICommands(t *testing.T) {
	tmpDir := t.TempDir()
	usersFile := filepath.Join(tmpDir, "users.yaml")

	t.Run("User Add Command", func(t *testing.T) {
		cmd := userAddCmd
		err := cmd.Flags().Set("username", "alice")
		require.NoError(t, err)
		err = cmd.Flags().Set("email", "alice@company.com")
		require.NoError(t, err)
		err = cmd.Flags().Set("groups", "DevOps,SecOps")
		require.NoError(t, err)
		err = cmd.Flags().Set("users-file", usersFile)
		require.NoError(t, err)

		err = runUserAdd(cmd, nil)
		require.NoError(t, err)

		la, err := auth.NewLocalAuthenticator(usersFile)
		require.NoError(t, err)
		users := la.ListUsers()
		require.Len(t, users, 1)
		assert.Equal(t, "alice", users[0].Username)
		assert.Equal(t, "local", users[0].Provider)
		assert.Equal(t, []string{"DevOps", "SecOps"}, users[0].Groups)
		assert.NotEmpty(t, users[0].Hash)
	})

	t.Run("User List Command", func(t *testing.T) {
		cmd := userListCmd
		err := cmd.Flags().Set("users-file", usersFile)
		require.NoError(t, err)

		err = runUserList(cmd, nil)
		require.NoError(t, err)
	})

	t.Run("User Disable Command", func(t *testing.T) {
		cmd := userDisableCmd
		err := cmd.Flags().Set("username", "alice")
		require.NoError(t, err)
		err = cmd.Flags().Set("users-file", usersFile)
		require.NoError(t, err)

		err = runUserDisable(cmd, nil)
		require.NoError(t, err)

		la, err := auth.NewLocalAuthenticator(usersFile)
		require.NoError(t, err)
		users := la.ListUsers()
		require.Len(t, users, 1)
		assert.True(t, users[0].Disabled)
	})

	t.Run("User Delete Command", func(t *testing.T) {
		cmd := userDeleteCmd
		err := cmd.Flags().Set("username", "alice")
		require.NoError(t, err)
		err = cmd.Flags().Set("users-file", usersFile)
		require.NoError(t, err)

		err = runUserDelete(cmd, nil)
		require.NoError(t, err)

		la, err := auth.NewLocalAuthenticator(usersFile)
		require.NoError(t, err)
		users := la.ListUsers()
		assert.Empty(t, users)
	})
}

func TestUserAddWithOTSLinkSuppressesPlaintext(t *testing.T) {
	tmpDir := t.TempDir()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/settings" {
			_, _ = w.Write([]byte(`{"appTitle":"OTS","disableFileAttachment":false}`))
			return
		}
		if r.URL.Path == "/api/create/raw" && r.Method == http.MethodPost {
			w.WriteHeader(http.StatusCreated)
			resp, _ := json.Marshal(map[string]any{
				"success":   true,
				"secret_id": "onboard-secret-id",
			})
			_, _ = w.Write(resp)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	linkUsersFile := filepath.Join(tmpDir, "users_ots_link.yaml")
	cmd := userAddCmd
	require.NoError(t, cmd.Flags().Set("username", "bob"))
	require.NoError(t, cmd.Flags().Set("email", "bob@company.com"))
	require.NoError(t, cmd.Flags().Set("users-file", linkUsersFile))
	require.NoError(t, cmd.Flags().Set("create-ots-link", "true"))
	require.NoError(t, cmd.Flags().Set("ots-url", srv.URL))
	t.Cleanup(func() {
		_ = cmd.Flags().Set("create-ots-link", "false")
	})

	oldStdout := os.Stdout
	rPipe, wPipe, err := os.Pipe()
	require.NoError(t, err)
	os.Stdout = wPipe

	runErr := runUserAdd(cmd, nil)
	_ = wPipe.Close()
	os.Stdout = oldStdout

	var outBuf bytes.Buffer
	_, _ = io.Copy(&outBuf, rPipe)
	_ = rPipe.Close()

	require.NoError(t, runErr)
	output := outBuf.String()
	assert.Contains(t, output, "Single-Use OTS Secret Link Generated")
	assert.NotContains(t, output, "Generated Password:")
	assert.NotContains(t, output, "Password:")
}

func TestUserHashPasswordAndConcurrentUpdateLock(t *testing.T) {
	t.Run("hash-password via stdin preserves spaces and produces valid Argon2id hash", func(t *testing.T) {
		var out bytes.Buffer
		cmd := userHashPasswordCmd
		const pw = "  SuperSecretPass 42!  "
		cmd.SetIn(strings.NewReader(pw + "\r\n"))
		cmd.SetOut(&out)
		require.NoError(t, cmd.Flags().Set("password-stdin", "true"))
		t.Cleanup(func() {
			cmd.SetIn(nil)
			cmd.SetOut(nil)
			_ = cmd.Flags().Set("password-stdin", "false")
		})

		require.NoError(t, runUserHashPassword(cmd, nil))
		hash := strings.TrimSpace(out.String())
		assert.True(t, strings.HasPrefix(hash, "$argon2id$v=19$"))
		assert.True(t, auth.VerifyPassword(pw, hash))
	})

	t.Run("compiled ots-cli user hash-password rejects empty stdin", func(t *testing.T) {
		binName := "ots-cli-hash-test"
		if runtime.GOOS == "windows" {
			binName += ".exe"
		}
		binPath := filepath.Join(t.TempDir(), binName)
		buildCmd := exec.CommandContext(context.Background(), "go", "build", "-o", binPath, ".") //#nosec:G204 // Controlled test build into t.TempDir()
		buildOut, buildErr := buildCmd.CombinedOutput()
		require.NoError(t, buildErr, "go build failed: %s", string(buildOut))

		okCmd := exec.CommandContext(context.Background(), binPath, "user", "hash-password", "--password-stdin") //#nosec:G204 // Controlled compiled test binary
		okCmd.Stdin = strings.NewReader("CliBinaryPass99!\n")
		okOut, okErr := okCmd.Output()
		require.NoError(t, okErr)
		assert.True(t, auth.VerifyPassword("CliBinaryPass99!", strings.TrimSpace(string(okOut))))

		emptyCmd := exec.CommandContext(context.Background(), binPath, "user", "hash-password", "--password-stdin") //#nosec:G204 // Controlled compiled test binary
		emptyCmd.Stdin = strings.NewReader("\n")
		_, emptyErr := emptyCmd.CombinedOutput()
		require.Error(t, emptyErr)
	})

	t.Run("concurrent user additions under file lock preserve all accounts", func(t *testing.T) {
		usersFile := filepath.Join(t.TempDir(), "concurrent-users.yaml")
		const total = 6
		var wg sync.WaitGroup
		errs := make([]error, total)

		for i := range total {
			wg.Go(func() {
				la, err := auth.NewLocalAuthenticator(usersFile)
				if err != nil {
					errs[i] = err
					return
				}
				errs[i] = la.UpdateUsers(func(dir auth.UserDirectory) (auth.UserDirectory, error) {
					return auth.UpsertUser(dir, auth.UserRecord{
						Username: fmt.Sprintf("user-%d", i),
						Provider: "local",
						Hash:     "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHR2YWx1ZQ$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
						Groups:   []string{"OTS-Creators"},
					}), nil
				})
			})
		}
		wg.Wait()
		for _, err := range errs {
			require.NoError(t, err)
		}

		la, err := auth.NewLocalAuthenticator(usersFile)
		require.NoError(t, err)
		assert.Len(t, la.ListUsers(), total)
	})
}

func TestUserCommandProviderValidationAndListOutput(t *testing.T) {
	usersFile := filepath.Join(t.TempDir(), "users.yaml")
	t.Cleanup(func() {
		_ = userAddCmd.Flags().Set("provider", "local")
		_ = userAddCmd.Flags().Set("username", "")
		_ = userAddCmd.Flags().Set("groups", "")
		_ = userAddCmd.Flags().Set("password-stdin", "false")
		userAddCmd.SetIn(nil)
		userListCmd.SetOut(nil)
	})

	// Passwordless forwardauth & oidc users succeed
	require.NoError(t, userAddCmd.Flags().Set("username", "fwduser"))
	require.NoError(t, userAddCmd.Flags().Set("provider", "forwardauth"))
	require.NoError(t, userAddCmd.Flags().Set("groups", "Viewers"))
	require.NoError(t, userAddCmd.Flags().Set("users-file", usersFile))
	require.NoError(t, runUserAdd(userAddCmd, nil))

	require.NoError(t, userAddCmd.Flags().Set("username", "oidcuser"))
	require.NoError(t, userAddCmd.Flags().Set("provider", "oidc"))
	require.NoError(t, userAddCmd.Flags().Set("groups", "OTS-Creators"))
	require.NoError(t, userAddCmd.Flags().Set("users-file", usersFile))
	require.NoError(t, runUserAdd(userAddCmd, nil))

	laVerify, err := auth.NewLocalAuthenticator(usersFile)
	require.NoError(t, err)
	var foundOIDC bool
	for _, u := range laVerify.ListUsers() {
		if u.Username == "oidcuser" {
			foundOIDC = true
			assert.Equal(t, "oidc", u.Provider)
			assert.Empty(t, u.Hash)
		}
	}
	assert.True(t, foundOIDC)

	// Updating existing local user to oidc scrubs previous hash; invalid username & --password-stdin on oidc fail
	require.NoError(t, userAddCmd.Flags().Set("username", "rebindcli"))
	require.NoError(t, userAddCmd.Flags().Set("provider", "local"))
	require.NoError(t, userAddCmd.Flags().Set("groups", "OTS-Creators"))
	require.NoError(t, userAddCmd.Flags().Set("users-file", usersFile))
	require.NoError(t, runUserAdd(userAddCmd, nil))

	require.NoError(t, userAddCmd.Flags().Set("provider", "oidc"))
	require.NoError(t, runUserAdd(userAddCmd, nil))

	laRebind, err := auth.NewLocalAuthenticator(usersFile)
	require.NoError(t, err)
	for _, u := range laRebind.ListUsers() {
		if u.Username == "rebindcli" {
			assert.Equal(t, "oidc", u.Provider)
			assert.Empty(t, u.Hash)
		}
	}

	require.NoError(t, userAddCmd.Flags().Set("password-stdin", "true"))
	require.Error(t, runUserAdd(userAddCmd, nil))
	require.NoError(t, userAddCmd.Flags().Set("password-stdin", "false"))

	require.NoError(t, userAddCmd.Flags().Set("username", "bad:colon"))
	require.Error(t, runUserAdd(userAddCmd, nil))

	// user list runs cleanly on populated file & disable/delete fail on missing user
	require.NoError(t, userListCmd.Flags().Set("users-file", usersFile))
	require.NoError(t, runUserList(userListCmd, nil))

	require.NoError(t, userDisableCmd.Flags().Set("users-file", usersFile))
	require.NoError(t, userDisableCmd.Flags().Set("username", "ghost"))
	require.Error(t, runUserDisable(userDisableCmd, nil))

	require.NoError(t, userDeleteCmd.Flags().Set("users-file", usersFile))
	require.NoError(t, userDeleteCmd.Flags().Set("username", "ghost"))
	require.Error(t, runUserDelete(userDeleteCmd, nil))
}

func TestUserCommandLDAPProviderValidation(t *testing.T) {
	usersFile := filepath.Join(t.TempDir(), "users.yaml")
	t.Cleanup(func() {
		_ = userAddCmd.Flags().Set("provider", "local")
		_ = userAddCmd.Flags().Set("username", "")
		_ = userAddCmd.Flags().Set("groups", "")
		_ = userAddCmd.Flags().Set("password-stdin", "false")
	})

	require.NoError(t, userAddCmd.Flags().Set("username", "ldapuser"))
	require.NoError(t, userAddCmd.Flags().Set("provider", "ldap"))
	require.NoError(t, userAddCmd.Flags().Set("groups", "OTS-Admins"))
	require.NoError(t, userAddCmd.Flags().Set("users-file", usersFile))
	require.NoError(t, runUserAdd(userAddCmd, nil))

	laLDAP, err := auth.NewLocalAuthenticator(usersFile)
	require.NoError(t, err)
	var foundLDAP bool
	for _, u := range laLDAP.ListUsers() {
		if u.Username == "ldapuser" {
			foundLDAP = true
			assert.Equal(t, "ldap", u.Provider)
			assert.Empty(t, u.Hash)
		}
	}
	assert.True(t, foundLDAP)

	// --password-stdin must be rejected for ldap provider too
	require.NoError(t, userAddCmd.Flags().Set("username", "ldapbadstdin"))
	require.NoError(t, userAddCmd.Flags().Set("password-stdin", "true"))
	require.Error(t, runUserAdd(userAddCmd, nil))
	require.NoError(t, userAddCmd.Flags().Set("password-stdin", "false"))

	// Unsupported provider returns error
	require.NoError(t, userAddCmd.Flags().Set("username", "baduser"))
	require.NoError(t, userAddCmd.Flags().Set("provider", "saml"))
	require.Error(t, runUserAdd(userAddCmd, nil))
}
