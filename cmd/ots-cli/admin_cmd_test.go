package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/edsilegxrepo/ots/pkg/client"
)

func TestAdminCLISubcommands(t *testing.T) {
	var (
		gotAuthHeader  string
		gotPurgeBody   map[string]string
		gotUpsertBody  map[string]any
		gotDeleted     string
		validSHA256Hex = strings.Repeat("a", 64)
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuthHeader = r.Header.Get("Authorization")
		switch gotAuthHeader {
		case "Bearer forbidden-tok":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"Forbidden: admin role required"}`))
			return
		case "Bearer rate-tok":
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"Rate limit exceeded"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/admin/stats":
			_, _ = w.Write([]byte(`{"storage_backend":"redis","stored_secrets_count":4}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/admin/audit":
			_, _ = w.Write([]byte(`{"events":[{"event_id":"evt_2","event_type":"secret_created"},{"event_id":"evt_1","event_type":"auth_success"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/admin/purge":
			_ = json.NewDecoder(r.Body).Decode(&gotPurgeBody)
			_, _ = w.Write([]byte(`{"success":true,"purged":true}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/admin/users":
			_, _ = w.Write([]byte(`{"users":[{"username":"alice","provider":"local"}],"count":1}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/admin/users":
			_ = json.NewDecoder(r.Body).Decode(&gotUpsertBody)
			_, _ = w.Write([]byte(`{"success":true,"user":{"username":"bob","provider":"oidc"}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/api/admin/users/alice":
			gotDeleted = "alice"
			_, _ = w.Write([]byte(`{"success":true,"deleted":"alice"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// Stats
	var outBuf bytes.Buffer
	t.Cleanup(func() {
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
		_ = adminCmd.PersistentFlags().Set("token", "")
	})
	rootCmd.SetOut(&outBuf)
	rootCmd.SetArgs([]string{"admin", "stats", "--instance", srv.URL, "--token", "admin-jwt"})
	require.NoError(t, rootCmd.Execute())
	assert.Equal(t, "Bearer admin-jwt", gotAuthHeader)
	assert.Contains(t, outBuf.String(), `"stored_secrets_count": 4`)

	// Audit chronological output
	outBuf.Reset()
	rootCmd.SetArgs([]string{"admin", "audit", "--instance", srv.URL, "--token", "admin-jwt", "--limit", "10"})
	require.NoError(t, rootCmd.Execute())
	assert.Contains(t, outBuf.String(), "evt_1")
	assert.Contains(t, outBuf.String(), "evt_2")

	// Purge by valid SHA-256 hash
	outBuf.Reset()
	rootCmd.SetArgs([]string{"admin", "purge", "--instance", srv.URL, "--token", "admin-jwt", "--hash", validSHA256Hex, "--id", ""})
	require.NoError(t, rootCmd.Execute())
	assert.Equal(t, validSHA256Hex, gotPurgeBody["redis_key_hash"])

	// Users list, upsert & delete
	outBuf.Reset()
	rootCmd.SetArgs([]string{"admin", "users", "list", "--instance", srv.URL, "--token", "admin-jwt"})
	require.NoError(t, rootCmd.Execute())
	assert.Contains(t, outBuf.String(), `"username": "alice"`)

	outBuf.Reset()
	rootCmd.SetArgs([]string{"admin", "users", "upsert", "--instance", srv.URL, "--token", "admin-jwt", "--username", "bob", "--provider", "oidc", "--email", "bob@example.com", "--groups", "OTS-Admins"})
	require.NoError(t, rootCmd.Execute())
	assert.Equal(t, "bob", gotUpsertBody["username"])
	assert.Equal(t, "oidc", gotUpsertBody["provider"])

	outBuf.Reset()
	rootCmd.SetArgs([]string{"admin", "users", "delete", "--instance", srv.URL, "--token", "admin-jwt", "--username", "alice"})
	require.NoError(t, rootCmd.Execute())
	assert.Equal(t, "alice", gotDeleted)

	// Invalid hash rejected before HTTP call -> ExitInvalidArgs (2)
	rootCmd.SetArgs([]string{"admin", "purge", "--instance", srv.URL, "--token", "admin-jwt", "--hash", "not-sha256", "--id", ""})
	invalidErr := rootCmd.Execute()
	require.ErrorIs(t, invalidErr, client.ErrInvalidInput)
	assert.Equal(t, ExitInvalidArgs, mapExitCode(invalidErr))

	// 403 Forbidden -> ExitAuthError (5), 429 Too Many Requests -> ExitQuotaError (7)
	rootCmd.SetArgs([]string{"admin", "stats", "--instance", srv.URL, "--token", "forbidden-tok"})
	err := rootCmd.Execute()
	require.Error(t, err)
	require.ErrorIs(t, err, client.ErrForbidden)
	assert.Equal(t, ExitAuthError, mapExitCode(err))

	rootCmd.SetArgs([]string{"admin", "stats", "--instance", srv.URL, "--token", "rate-tok"})
	rateErr := rootCmd.Execute()
	require.ErrorIs(t, rateErr, client.ErrRateLimited)
	assert.Equal(t, ExitQuotaError, mapExitCode(rateErr))
}

func TestAuditFollowCacheFIFOEviction(t *testing.T) {
	cache := newAuditFollowCache(3)
	cache.add("evt_1")
	cache.add("evt_2")
	cache.add("evt_3")
	assert.True(t, cache.has("evt_1"))
	assert.True(t, cache.has("evt_3"))

	// Adding 4th evicts only oldest (evt_1), keeping evt_2 and evt_3 intact.
	cache.add("evt_4")
	assert.False(t, cache.has("evt_1"))
	assert.True(t, cache.has("evt_2"))
	assert.True(t, cache.has("evt_3"))
	assert.True(t, cache.has("evt_4"))
}
