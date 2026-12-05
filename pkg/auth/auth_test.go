// Package auth implements authentication and authorization test suites.
package auth

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	goredis "github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/edsilegxrepo/ots/pkg/audit"
)

func TestForwardAuthAuthenticator(t *testing.T) {
	cfg := ForwardAuthConfig{
		Enabled:         true,
		UserHeader:      "Remote-User",
		EmailHeader:     "Remote-Email",
		GroupsHeader:    "Remote-Groups",
		HeaderDelimiter: ",",
		TrustedProxies:  []string{"127.0.0.1", "10.0.0.0/8"},
	}

	fa, err := NewForwardAuthAuthenticator(cfg)
	require.NoError(t, err)

	t.Run("Trusted Proxy Header Extraction", func(t *testing.T) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create", nil)
		req.RemoteAddr = "127.0.0.1:54321"
		req.Header.Set("Remote-User", "alice@company.com")
		req.Header.Set("Remote-Email", "alice@company.com")
		req.Header.Set("Remote-Groups", "DevOps, SecOps")

		identity, err := fa.Authenticate(req)
		require.NoError(t, err)
		assert.Equal(t, "alice@company.com", identity.Username)
		assert.Equal(t, "alice@company.com", identity.Email)
		assert.Equal(t, []string{"DevOps", "SecOps"}, identity.Groups)
		assert.Equal(t, "forwardauth", identity.Provider)
	})

	t.Run("Untrusted Proxy Spoofing Rejection", func(t *testing.T) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create", nil)
		req.RemoteAddr = "203.0.113.195:12345" // Untrusted IP
		req.Header.Set("Remote-User", "hacker@evil.com")

		identity, err := fa.Authenticate(req)
		require.ErrorIs(t, err, ErrUntrustedProxy)
		assert.Nil(t, identity)
	})

	t.Run("Missing User Header Rejection", func(t *testing.T) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create", nil)
		req.RemoteAddr = "127.0.0.1:54321"

		identity, err := fa.Authenticate(req)
		require.ErrorIs(t, err, ErrMissingUser)
		assert.Nil(t, identity)
	})
}

func TestLocalArgon2idAuthenticator(t *testing.T) {
	tmpDir := t.TempDir()
	usersFile := filepath.Join(tmpDir, "users.yaml")

	passHash, err := HashPassword("SuperSecret123!")
	require.NoError(t, err)
	assert.True(t, VerifyPassword("SuperSecret123!", passHash))
	assert.False(t, VerifyPassword("WrongPass", passHash))

	la, err := NewLocalAuthenticator(usersFile)
	require.NoError(t, err)

	err = la.AddUser(UserRecord{
		Username: "bob",
		Hash:     passHash,
		Email:    "bob@company.com",
		Groups:   []string{"OTS-Creators"},
	})
	require.NoError(t, err)

	err = la.SaveUsers()
	require.NoError(t, err)

	t.Run("Valid HTTP Basic Credentials", func(t *testing.T) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create", nil)
		req.SetBasicAuth("bob", "SuperSecret123!")

		identity, err := la.AuthenticateBasic(req)
		require.NoError(t, err)
		assert.Equal(t, "bob", identity.Username)
		assert.Equal(t, []string{"OTS-Creators"}, identity.Groups)
		assert.Equal(t, "local", identity.Provider)
	})

	t.Run("Invalid HTTP Basic Credentials", func(t *testing.T) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create", nil)
		req.SetBasicAuth("bob", "WrongPass")

		identity, err := la.AuthenticateBasic(req)
		require.ErrorIs(t, err, ErrInvalidCredentials)
		assert.Nil(t, identity)
	})

	t.Run("Empty Hash and Cross-Provider Bypass Prevention", func(t *testing.T) {
		secDir := t.TempDir()
		secFile := filepath.Join(secDir, "users_sec.yaml")
		secAuth, err := NewLocalAuthenticator(secFile)
		require.NoError(t, err)

		require.NoError(t, secAuth.AddUser(UserRecord{
			Username: "empty_hash_user",
			Provider: "local",
			Hash:     "",
			Groups:   []string{"DevOps"},
		}))
		require.NoError(t, secAuth.AddUser(UserRecord{
			Username: "sso_user",
			Provider: "forwardauth",
			Hash:     passHash,
			Groups:   []string{"DevOps"},
		}))

		reqEmpty := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create", nil)
		reqEmpty.SetBasicAuth("empty_hash_user", "anything")
		_, err = secAuth.AuthenticateBasic(reqEmpty)
		require.ErrorIs(t, err, ErrInvalidCredentials)

		reqSSO := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create", nil)
		reqSSO.SetBasicAuth("sso_user", "SuperSecret123!")
		_, err = secAuth.AuthenticateBasic(reqSSO)
		require.ErrorIs(t, err, ErrInvalidCredentials)
	})
}

func TestLocalAuthUserManagementAndFailures(t *testing.T) {
	tmpDir := t.TempDir()
	passHash, err := HashPassword("SuperSecret123!")
	require.NoError(t, err)

	la, err := NewLocalAuthenticator(filepath.Join(tmpDir, "users_mgmt.yaml"))
	require.NoError(t, err)
	require.NoError(t, la.AddUser(UserRecord{Username: "bob", Hash: passHash, Groups: []string{"OTS-Creators"}}))
	require.NoError(t, la.SaveUsers())

	t.Run("User Management Operations", func(t *testing.T) {
		err := la.AddUser(UserRecord{
			Username: "disabled_user",
			Hash:     passHash,
			Disabled: true,
		})
		require.NoError(t, err)

		err = la.AddUser(UserRecord{
			Username: "disabled_user",
			Hash:     passHash,
			Disabled: true,
		})
		require.NoError(t, err)

		users := la.ListUsers()
		require.Len(t, users, 2)

		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create", nil)
		req.SetBasicAuth("disabled_user", "SuperSecret123!")
		_, err = la.AuthenticateBasic(req)
		require.ErrorIs(t, err, ErrUserDisabled)

		req.SetBasicAuth("unknown_user", "SuperSecret123!")
		_, err = la.AuthenticateBasic(req)
		require.ErrorIs(t, err, ErrUserNotFound)

		require.NoError(t, la.DeleteUser("bob"))

		emptyLA := &LocalAuthenticator{}
		require.Error(t, emptyLA.SaveUsers())
		require.NoError(t, emptyLA.loadUsersLocked())
	})

	t.Run("Argon2id Verification Failures", func(t *testing.T) {
		assert.False(t, VerifyPassword("any", "invalid_argon_string"))
		assert.False(t, VerifyPassword("any", "$argon2id$v=19$m=65536,t=3,p=2$invalid_b64_salt$invalid_b64_hash"))
		assert.False(t, VerifyPassword("any", "$argon2id$v=19$m=0,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
		assert.False(t, VerifyPassword("any", "$argon2id$v=19$m=4294967295,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
		assert.False(t, VerifyPassword("any", "$argon2id$v=19$m=65536,t=0,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
		assert.False(t, VerifyPassword("any", "$argon2id$v=19$m=65536,t=3,p=0$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
	})
}

func TestRBACEvaluator(t *testing.T) {
	policy := IAMPolicy{
		DefaultPolicy: "deny",
		AllowedGroups: []string{"DevOps", "Security"},
	}

	rbac := NewRBACEvaluator(policy, []string{"/api/create", "/api/burn", "/api/isWritable"})

	t.Run("Endpoint Protection Check", func(t *testing.T) {
		assert.True(t, rbac.IsProtectedEndpoint("/api/create"))
		assert.True(t, rbac.IsProtectedEndpoint("/api/create/raw"), "/api/create/raw must be protected")
		assert.True(t, rbac.IsProtectedEndpoint("/api/create/"), "trailing slash must be normalized")
		assert.True(t, rbac.IsProtectedEndpoint("/api/burn/57a87bbd-fc58-4716-aa36-511d027a40aa"), "segment prefix must protect /api/burn/{id}")
		assert.True(t, rbac.IsProtectedEndpoint("/api/isWritable"), "explicitly configured /api/isWritable must be protected")
		assert.False(t, rbac.IsProtectedEndpoint("/secret"))
		assert.False(t, rbac.IsProtectedEndpoint("/api/get/12345"))
		assert.False(t, rbac.IsProtectedEndpoint("/api/healthz"))
	})

	t.Run("Authorization Evaluation", func(t *testing.T) {
		authorizedUser := &UserIdentity{Username: "alice", Groups: []string{"DevOps"}}
		unauthorizedUser := &UserIdentity{Username: "charlie", Groups: []string{"Guest"}}

		assert.True(t, rbac.IsAuthorized(authorizedUser))
		assert.False(t, rbac.IsAuthorized(unauthorizedUser))
	})
}

func TestLoadIAMConfig(t *testing.T) {
	yamlWithIAMRoot := []byte(`
iam:
  enabled: true
  connector: forwardauth
  policy:
    allowedGroups: ["DevOps"]
`)

	cfg, err := LoadIAMConfig(yamlWithIAMRoot)
	require.NoError(t, err)
	assert.True(t, cfg.Enabled)
	assert.Equal(t, "forwardauth", cfg.Connector)
	assert.Equal(t, []string{"DevOps"}, cfg.Policy.AllowedGroups)
}

func TestAuthMiddleware(t *testing.T) {
	cfg := IAMConfig{
		Enabled:            true,
		Connector:          "forwardauth",
		ProtectedEndpoints: []string{"/api/create"},
		Policy: IAMPolicy{
			DefaultPolicy: "deny",
			AllowedGroups: []string{"DevOps"},
		},
		Connectors: IAMConnectors{
			ForwardAuth: ForwardAuthConfig{
				Enabled:         true,
				UserHeader:      "Remote-User",
				GroupsHeader:    "Remote-Groups",
				HeaderDelimiter: ",",
				TrustedProxies:  []string{"127.0.0.1"},
			},
		},
	}

	la, err := NewLocalAuthenticator("")
	require.NoError(t, err)
	require.NoError(t, la.AddUser(UserRecord{Username: "alice", Provider: "forwardauth"}))
	require.NoError(t, la.AddUser(UserRecord{Username: "charlie", Provider: "forwardauth"}))

	am, err := NewAuthMiddleware(cfg, la)
	require.NoError(t, err)

	handler := am.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := GetUserIdentity(r)
		if id != nil {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(id.Username))
		} else {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("anonymous"))
		}
	}))

	t.Run("Unprotected Endpoint Pass-Through", func(t *testing.T) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/healthz", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "anonymous", rec.Body.String())
	})

	t.Run("Protected Authorized Request", func(t *testing.T) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create", nil)
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("Remote-User", "alice")
		req.Header.Set("Remote-Groups", "DevOps")

		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "alice", rec.Body.String())
	})

	t.Run("Protected Unauthenticated Request", func(t *testing.T) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create", nil)
		req.RemoteAddr = "127.0.0.1:12345"

		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
	})

	t.Run("Protected Forbidden Request", func(t *testing.T) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create", nil)
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("Remote-User", "charlie")
		req.Header.Set("Remote-Groups", "Guests")

		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusForbidden, rec.Code)
	})
}

func TestAuthExtendedConnectorAndPolicyValidation(t *testing.T) {
	// Test LoadIAMConfig invalid YAML
	_, err := LoadIAMConfig([]byte("invalid_yaml: ["))
	require.Error(t, err)

	// Test NewAuthMiddleware disabled IAM
	cfgDisabled := IAMConfig{Enabled: false}
	amDisabled, err := NewAuthMiddleware(cfgDisabled, nil)
	require.NoError(t, err)
	assert.False(t, amDisabled.config.Enabled)

	// Test RBAC Default Policy Allow
	var emptyGroups []string
	policyAllow := IAMPolicy{
		DefaultPolicy: "allow",
		AllowedGroups: emptyGroups,
	}
	eval := NewRBACEvaluator(policyAllow, []string{"/api/create"})
	id := &UserIdentity{Username: "bob", Groups: []string{"Users"}}
	assert.True(t, eval.IsAuthorized(id))

	// Test RBAC Nil User
	assert.False(t, eval.IsAuthorized(nil))
}

func TestLocalAuthenticatorConcurrencyAndReload(t *testing.T) {
	tmpDir := t.TempDir()
	usersFile := filepath.Join(tmpDir, "users.yaml")

	passHash, err := HashPassword("ParallelPass123!")
	require.NoError(t, err)

	la, err := NewLocalAuthenticator(usersFile)
	require.NoError(t, err)

	require.NoError(t, la.AddUser(UserRecord{
		Username: "alice",
		Provider: "local",
		Hash:     passHash,
		Groups:   []string{"Users"},
	}))
	require.NoError(t, la.SaveUsers())

	const (
		authWorkers = 12
		saveWorkers = 4
	)
	authErrs := make([]error, authWorkers)
	saveErrs := make([]error, saveWorkers)

	var wg sync.WaitGroup
	for i := range authWorkers {
		wg.Go(func() {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/create", nil)
			req.SetBasicAuth("alice", "ParallelPass123!")
			id, authErr := la.AuthenticateBasic(req)
			authErrs[i] = authErr
			if id != nil {
				assert.Equal(t, "alice", id.Username)
			}
		})
	}
	for i := range saveWorkers {
		wg.Go(func() {
			users := la.ListUsers()
			assert.NotEmpty(t, users)
			saveErrs[i] = la.SaveUsers()
		})
	}
	wg.Wait()
	for _, err := range authErrs {
		require.NoError(t, err)
	}
	for _, err := range saveErrs {
		require.NoError(t, err)
	}
}

func TestSessionStoreMemoryAndRedis(t *testing.T) {
	ident := &UserIdentity{
		Username: "bob",
		Email:    "bob@example.com",
		Groups:   []string{"OTS-Creators", "DevOps"},
		Provider: "local",
		AuthTime: time.Now().UTC(),
	}

	t.Run("MemorySessionStore lifecycle and TTL", func(t *testing.T) {
		store := NewMemorySessionStore(80 * time.Millisecond)
		defer func() { _ = store.Close() }()

		tok, err := store.Create(ident)
		require.NoError(t, err)
		assert.GreaterOrEqual(t, len(tok), 40)

		got, err := store.Get(tok)
		require.NoError(t, err)
		assert.Equal(t, "bob", got.Username)
		assert.Equal(t, []string{"OTS-Creators", "DevOps"}, got.Groups)

		require.NoError(t, store.Delete(tok))
		_, err = store.Get(tok)
		require.ErrorIs(t, err, ErrSessionNotFound)

		tokExp, err := store.Create(ident)
		require.NoError(t, err)
		require.Eventually(t, func() bool {
			_, getErr := store.Get(tokExp)
			return getErr != nil
		}, time.Second, 20*time.Millisecond)
	})

	t.Run("RedisSessionStore lifecycle and SETEX TTL", func(t *testing.T) {
		mr := miniredis.RunT(t)
		rc := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
		defer func() { _ = rc.Close() }()

		store, err := NewRedisSessionStore(rc, 2*time.Second)
		require.NoError(t, err)
		defer func() { _ = store.Close() }()

		tok, err := store.Create(ident)
		require.NoError(t, err)
		assert.NotContains(t, strings.Join(mr.Keys(), ","), tok, "raw token must not be stored in Redis key")

		got, err := store.Get(tok)
		require.NoError(t, err)
		assert.Equal(t, "bob", got.Username)

		mr.FastForward(3 * time.Second)
		_, err = store.Get(tok)
		require.ErrorIs(t, err, ErrSessionNotFound)

		tokDel, err := store.Create(ident)
		require.NoError(t, err)
		require.NoError(t, store.Delete(tokDel))
		_, err = store.Get(tokDel)
		require.ErrorIs(t, err, ErrSessionNotFound)
	})
}

func TestAuthMiddlewareSessionEndpointsAndRateLimit(t *testing.T) {
	tmpDir := t.TempDir()
	usersFile := filepath.Join(tmpDir, "users.yaml")
	passHash, err := HashPassword("CorrectPass123!")
	require.NoError(t, err)

	la, err := NewLocalAuthenticator(usersFile)
	require.NoError(t, err)
	require.NoError(t, la.UpdateUsers(func(dir UserDirectory) (UserDirectory, error) {
		return UpsertUser(dir, UserRecord{
			Username: "bob",
			Provider: "local",
			Hash:     passHash,
			Email:    "bob@example.com",
			Groups:   []string{"OTS-Creators"},
		}), nil
	}))

	cfg := IAMConfig{
		Enabled:            true,
		Connector:          "local",
		UsersFilePath:      usersFile,
		ProtectedEndpoints: []string{"/api/create", "/api/isWritable"},
		Policy: IAMPolicy{
			DefaultPolicy: "deny",
			AllowedGroups: []string{"OTS-Creators"},
		},
	}
	am, err := NewAuthMiddleware(cfg, la)
	require.NoError(t, err)
	defer func() { _ = am.Close() }()
	am.WithCookieSecurity(false, func(r *http.Request) bool {
		return strings.HasPrefix(r.RemoteAddr, "10.0.0.")
	})

	// 1. Account rate limit stops distributed IPs after 5 failures for "bob".
	for i := range defaultLoginAccountLimit {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/auth/login",
			strings.NewReader(`{"username":"bob","password":"WrongPassword!"}`))
		req.RemoteAddr = "198.51.100." + string(rune('1'+i)) + ":1234"
		rec := httptest.NewRecorder()
		am.HandleLogin(rec, req)
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
	}
	reqLocked := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/auth/login",
		strings.NewReader(`{"username":"BOB","password":"CorrectPass123!"}`))
	reqLocked.RemoteAddr = "203.0.113.9:1234"
	recLocked := httptest.NewRecorder()
	am.HandleLogin(recLocked, reqLocked)
	assert.Equal(t, http.StatusTooManyRequests, recLocked.Code)
	assert.NotEmpty(t, recLocked.Header().Get("Retry-After"))

	// 2. Fresh limiter verifies cookie Secure gating, disabled invalidation, and concurrent UpdateUsers lock.
	verifyCookieAndDisableInvalidation(t, la, cfg)
}

func verifyCookieAndDisableInvalidation(t *testing.T, la *LocalAuthenticator, cfg IAMConfig) {
	t.Helper()

	am, err := NewAuthMiddleware(cfg, la)
	require.NoError(t, err)
	defer func() { _ = am.Close() }()
	am.WithCookieSecurity(false, func(r *http.Request) bool {
		return strings.HasPrefix(r.RemoteAddr, "10.0.0.")
	})

	// HTTP loopback gets non-Secure HttpOnly SameSite=Lax cookie; trusted HTTPS proxy gets Secure.
	reqHTTP := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/auth/login",
		strings.NewReader(`{"username":"bob","password":"CorrectPass123!"}`))
	reqHTTP.RemoteAddr = "127.0.0.1:1234"
	recHTTP := httptest.NewRecorder()
	am.HandleLogin(recHTTP, reqHTTP)
	require.Equal(t, http.StatusOK, recHTTP.Code)
	require.Len(t, recHTTP.Result().Cookies(), 1)
	httpCookie := recHTTP.Result().Cookies()[0]
	assert.Equal(t, SessionCookieName, httpCookie.Name)
	assert.True(t, httpCookie.HttpOnly)
	assert.Equal(t, http.SameSiteLaxMode, httpCookie.SameSite)
	assert.False(t, httpCookie.Secure)

	reqProxy := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/auth/login",
		strings.NewReader(`{"username":"bob","password":"CorrectPass123!"}`))
	reqProxy.RemoteAddr = "10.0.0.5:4321"
	reqProxy.Header.Set("X-Forwarded-Proto", "https")
	recProxy := httptest.NewRecorder()
	am.HandleLogin(recProxy, reqProxy)
	require.Equal(t, http.StatusOK, recProxy.Code)
	require.Len(t, recProxy.Result().Cookies(), 1)
	assert.True(t, recProxy.Result().Cookies()[0].Secure)

	// Spoofed X-Forwarded-Proto from untrusted IP does NOT elevate Secure.
	reqSpoof := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/auth/login",
		strings.NewReader(`{"username":"bob","password":"CorrectPass123!"}`))
	reqSpoof.RemoteAddr = "198.51.100.77:4321"
	reqSpoof.Header.Set("X-Forwarded-Proto", "https")
	recSpoof := httptest.NewRecorder()
	am.HandleLogin(recSpoof, reqSpoof)
	require.Equal(t, http.StatusOK, recSpoof.Code)
	require.Len(t, recSpoof.Result().Cookies(), 1)
	assert.False(t, recSpoof.Result().Cookies()[0].Secure)

	var payload map[string]any
	require.NoError(t, json.Unmarshal(recHTTP.Body.Bytes(), &payload))
	assert.Equal(t, "success", payload["status"])

	// Disable bob in users.yaml -> existing session cookie is immediately invalidated via ResolveActiveIdentity.
	require.NoError(t, la.UpdateUsers(func(dir UserDirectory) (UserDirectory, error) {
		for i := range dir.Users {
			if dir.Users[i].Username == "bob" {
				dir.Users[i].Disabled = true
			}
		}
		return dir, nil
	}))
	reqMe := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/auth/me", nil)
	reqMe.AddCookie(httpCookie)
	recMe := httptest.NewRecorder()
	am.HandleMe(recMe, reqMe)
	assert.Equal(t, http.StatusUnauthorized, recMe.Code)
}

func setupPhase8TestLocalAuth(t *testing.T, usersFile string) (*LocalAuthenticator, IAMConfig) {
	t.Helper()
	passHash, err := HashPassword("CorrectPass123!")
	require.NoError(t, err)

	la, err := NewLocalAuthenticator(usersFile)
	require.NoError(t, err)
	require.NoError(t, la.UpdateUsers(func(dir UserDirectory) (UserDirectory, error) {
		return UpsertUser(dir, UserRecord{
			Username: "bob",
			Provider: "local",
			Hash:     passHash,
			Groups:   []string{"OTS-Creators"},
		}), nil
	}))

	cfg := IAMConfig{
		Enabled:            true,
		Connector:          "local",
		UsersFilePath:      usersFile,
		ProtectedEndpoints: []string{"/api/create"},
		Policy:             IAMPolicy{DefaultPolicy: "deny", AllowedGroups: []string{"OTS-Creators"}},
	}
	return la, cfg
}

func TestAuthPhase8BasicAuthRateLimit(t *testing.T) {
	usersFile := filepath.Join(t.TempDir(), "users.yaml")
	la, cfg := setupPhase8TestLocalAuth(t, usersFile)

	am, amErr := NewAuthMiddleware(cfg, la)
	require.NoError(t, amErr)
	defer func() { _ = am.Close() }()

	_, credErr := la.AuthenticateCredentials("bob", strings.Repeat("a", maxPasswordBytes+1))
	require.ErrorIs(t, credErr, ErrInvalidCredentials)

	h := am.Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	for range defaultLoginAccountLimit {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create", nil)
		req.SetBasicAuth("bob", "BadPass!")
		req.RemoteAddr = "198.51.100.10:1111"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
	}
	req429 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create", nil)
	req429.SetBasicAuth("bob", "CorrectPass123!")
	req429.RemoteAddr = "198.51.100.10:2222"
	rec429 := httptest.NewRecorder()
	h.ServeHTTP(rec429, req429)
	assert.Equal(t, http.StatusTooManyRequests, rec429.Code)
}

func TestAuthPhase8TransientYAMLAndDeletedFile(t *testing.T) {
	usersFile := filepath.Join(t.TempDir(), "users.yaml")
	la, cfg := setupPhase8TestLocalAuth(t, usersFile)

	am, amErr := NewAuthMiddleware(cfg, la)
	require.NoError(t, amErr)
	defer func() { _ = am.Close() }()

	reqLogin := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/auth/login",
		strings.NewReader(`{"username":"bob","password":"CorrectPass123!"}`))
	reqLogin.RemoteAddr = "127.0.0.1:1000"
	recLogin := httptest.NewRecorder()
	am.HandleLogin(recLogin, reqLogin)
	require.Equal(t, http.StatusOK, recLogin.Code)
	cookie := recLogin.Result().Cookies()[0]

	validYAML, readErr := os.ReadFile(usersFile) //#nosec:G304 // Test path under t.TempDir()
	require.NoError(t, readErr)

	// Corrupt users.yaml -> fails closed with 401 yet does NOT delete the session token.
	require.NoError(t, os.WriteFile(usersFile, []byte("invalid: ["), 0o600))
	reqBad := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/auth/me", nil)
	reqBad.AddCookie(cookie)
	recBad := httptest.NewRecorder()
	am.HandleMe(recBad, reqBad)
	assert.Equal(t, http.StatusUnauthorized, recBad.Code)

	// Restore users.yaml -> same session cookie recovers.
	require.NoError(t, os.WriteFile(usersFile, validYAML, 0o600))
	reqOK := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/auth/me", nil)
	reqOK.AddCookie(cookie)
	recOK := httptest.NewRecorder()
	am.HandleMe(recOK, reqOK)
	assert.Equal(t, http.StatusOK, recOK.Code)

	// Delete users.yaml -> reloadIfNeeded clears in-memory directory immediately.
	require.NoError(t, os.Remove(usersFile))
	_, errAfterDelete := la.AuthenticateCredentials("bob", "CorrectPass123!")
	require.ErrorIs(t, errAfterDelete, ErrUserNotFound)
}

func TestAuthPhase8LoginAuditRollback(t *testing.T) {
	rPipe, wPipe := io.Pipe()
	require.NoError(t, rPipe.Close())
	auditLog, auditErr := audit.NewWithWriter(wPipe, audit.Config{BufferSize: 2, FailClosed: true})
	require.NoError(t, auditErr)
	defer func() { _ = auditLog.Close() }()
	require.NoError(t, auditLog.Emit(audit.Event{EventType: audit.EventAuthFailure}))
	require.Eventually(t, func() bool { return auditLog.EnsureAvailable() != nil }, 2*time.Second, 10*time.Millisecond)

	usersFile := filepath.Join(t.TempDir(), "users2.yaml")
	la, cfg := setupPhase8TestLocalAuth(t, usersFile)

	am, amErr := NewAuthMiddleware(cfg, la)
	require.NoError(t, amErr)
	defer func() { _ = am.Close() }()
	am.WithAuditLogger(auditLog, nil)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/auth/login",
		strings.NewReader(`{"username":"bob","password":"CorrectPass123!"}`))
	req.RemoteAddr = "127.0.0.1:9999"
	rec := httptest.NewRecorder()
	am.HandleLogin(rec, req)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.Empty(t, rec.Result().Cookies())
}
