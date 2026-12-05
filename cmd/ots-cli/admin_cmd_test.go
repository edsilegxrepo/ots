package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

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

	assertAdminUsersCLISubcommands(t, srv.URL, &outBuf, &gotUpsertBody, &gotDeleted)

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

func assertAdminUsersCLISubcommands(t *testing.T, srvURL string, outBuf *bytes.Buffer, gotUpsertBody *map[string]any, gotDeleted *string) {
	t.Helper()
	outBuf.Reset()
	rootCmd.SetArgs([]string{"admin", "users", "list", "--instance", srvURL, "--token", "admin-jwt"})
	require.NoError(t, rootCmd.Execute())
	assert.Contains(t, outBuf.String(), `"username": "alice"`)

	for _, tc := range []struct {
		user     string
		provider string
	}{
		{"bob", "oidc"},
		{"user2", "ldap"},
	} {
		outBuf.Reset()
		rootCmd.SetArgs([]string{"admin", "users", "upsert", "--instance", srvURL, "--token", "admin-jwt", "--username", tc.user, "--provider", tc.provider, "--email", tc.user + "@example.com", "--groups", "OTS-Admins"})
		require.NoError(t, rootCmd.Execute())
		assert.Equal(t, tc.user, (*gotUpsertBody)["username"])
		assert.Equal(t, tc.provider, (*gotUpsertBody)["provider"])
	}

	outBuf.Reset()
	rootCmd.SetArgs([]string{"admin", "users", "delete", "--instance", srvURL, "--token", "admin-jwt", "--username", "alice"})
	require.NoError(t, rootCmd.Execute())
	assert.Equal(t, "alice", *gotDeleted)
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

func TestAdminCLIFiltersPurgeIDFollowAndErrors(t *testing.T) {
	var gotAuditQuery string
	var gotPurgeID string
	var gotUpsert map[string]any
	var gotBasicUser, gotHeader string
	followCtx, followCancel := context.WithCancel(t.Context())
	t.Cleanup(followCancel)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get("X-Custom-Admin")
		u, _, _ := r.BasicAuth()
		if u != "" {
			gotBasicUser = u
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/admin/audit":
			gotAuditQuery = r.URL.RawQuery
			_, _ = w.Write([]byte(`{"events":[{"event_id":"e1","event_type":"secret_created"}]}`))
			if strings.Contains(r.URL.RawQuery, "limit=4") {
				time.AfterFunc(20*time.Millisecond, followCancel)
			}
		case r.Method == http.MethodPost && r.URL.Path == "/api/admin/purge":
			var b map[string]string
			_ = json.NewDecoder(r.Body).Decode(&b)
			gotPurgeID = b["secret_id"]
			_, _ = w.Write([]byte(`{"success":true}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/admin/users":
			_ = json.NewDecoder(r.Body).Decode(&gotUpsert)
			_, _ = w.Write([]byte(`{"success":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	var out bytes.Buffer
	t.Cleanup(func() {
		rootCmd.SetOut(nil)
		adminAuditCmd.SetContext(context.Background())
		_ = rootCmd.PersistentFlags().Set("user", "")
		_ = rootCmd.PersistentFlags().Set("header", "")
		_ = adminAuditCmd.Flags().Set("event-type", "")
		_ = adminAuditCmd.Flags().Set("user", "")
		_ = adminAuditCmd.Flags().Set("limit", "50")
		_ = adminAuditCmd.Flags().Set("follow", "false")
		_ = adminPurgeCmd.Flags().Set("hash", "")
		_ = adminPurgeCmd.Flags().Set("id", "")
		_ = adminUsersUpsertCmd.Flags().Set("password", "")
		_ = adminUsersUpsertCmd.Flags().Set("disabled", "false")
	})
	rootCmd.SetOut(&out)

	// Audit filters + -H, plus -u basic auth on purge
	rootCmd.SetArgs([]string{"admin", "audit", "--instance", srv.URL, "-H", "X-Custom-Admin: yes", "--event-type", "secret_created", "--user", "alice", "--limit", "5"})
	require.NoError(t, rootCmd.Execute())
	assert.Contains(t, gotAuditQuery, "event_type=secret_created")
	assert.Contains(t, gotAuditQuery, "user=alice")
	assert.Equal(t, "yes", gotHeader)

	rootCmd.SetArgs([]string{"admin", "purge", "--instance", srv.URL, "-u", "ops:pw", "--hash", "", "--id", "sec-auth"})
	require.NoError(t, rootCmd.Execute())
	assert.Equal(t, "ops", gotBasicUser)
	assert.Equal(t, "sec-auth", gotPurgeID)

	// Invalid limit <= 0
	rootCmd.SetArgs([]string{"admin", "audit", "--instance", srv.URL, "--limit", "0"})
	require.ErrorIs(t, rootCmd.Execute(), client.ErrInvalidInput)

	// Audit --follow exits cleanly on context cancellation inside handler
	out.Reset()
	adminAuditCmd.SetContext(followCtx)
	rootCmd.SetArgs([]string{"admin", "audit", "--instance", srv.URL, "--follow", "--limit", "4"})
	require.NoError(t, rootCmd.ExecuteContext(followCtx))
	assert.Equal(t, 1, strings.Count(out.String(), `"e1"`))

	// Purge --id vs mutual exclusion
	rootCmd.SetArgs([]string{"admin", "purge", "--instance", srv.URL, "--hash", "", "--id", "sec-123"})
	require.NoError(t, rootCmd.Execute())
	assert.Equal(t, "sec-123", gotPurgeID)

	rootCmd.SetArgs([]string{"admin", "purge", "--instance", srv.URL, "--id", "x", "--hash", strings.Repeat("b", 64)})
	require.ErrorIs(t, rootCmd.Execute(), client.ErrInvalidInput)
	rootCmd.SetArgs([]string{"admin", "purge", "--instance", srv.URL, "--id", "", "--hash", ""})
	require.ErrorIs(t, rootCmd.Execute(), client.ErrInvalidInput)

	// Upsert with --password & --disabled, plus blank username validation
	rootCmd.SetArgs([]string{"admin", "users", "upsert", "--instance", srv.URL, "--username", "carol", "--provider", "local", "--password", "Secret!1", "--disabled"})
	require.NoError(t, rootCmd.Execute())
	assert.Equal(t, "Secret!1", gotUpsert["password"])
	assert.Equal(t, true, gotUpsert["disabled"])

	rootCmd.SetArgs([]string{"admin", "users", "upsert", "--instance", srv.URL, "--username", " "})
	require.ErrorIs(t, rootCmd.Execute(), client.ErrInvalidInput)

	// mapAdminHTTPError status code mapping
	require.ErrorIs(t, mapAdminHTTPError(http.StatusBadRequest, []byte(`{"error":"bad"}`)), client.ErrInvalidInput)
	require.ErrorIs(t, mapAdminHTTPError(http.StatusUnauthorized, nil), client.ErrUnauthorized)
	require.ErrorIs(t, mapAdminHTTPError(http.StatusNotFound, nil), client.ErrSecretNotFound)
	assert.Contains(t, mapAdminHTTPError(http.StatusInternalServerError, []byte("boom")).Error(), "HTTP 500")
}
