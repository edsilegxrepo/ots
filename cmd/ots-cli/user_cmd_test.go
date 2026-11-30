package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
		assert.Len(t, users, 0)
	})

	t.Run("User Add With OTS Link Suppresses Plaintext Password", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/api/settings" {
				_, _ = w.Write([]byte(`{"appTitle":"OTS","disableFileAttachment":false}`))
				return
			}
			if r.URL.Path == "/api/create" && r.Method == http.MethodPost {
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
	})
}
