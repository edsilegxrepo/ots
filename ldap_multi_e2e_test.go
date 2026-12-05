//go:build e2e

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/edsilegxrepo/ots/pkg/audit"
	"github.com/edsilegxrepo/ots/pkg/auth"
	"github.com/edsilegxrepo/ots/pkg/storage/memory"
)

const (
	e2e4BindDN   = "cn=ots-svc,ou=Service,dc=corp,dc=example"
	e2e4BindPass = "E2ELdapBindSecret!9" //#nosec:G101 -- Test fixture secret
	e2e4BaseDN   = "dc=corp,dc=example"
	e2e4LDAPPass = "E2ELdapUserPass!9"
)

type e2eLDAPSServer struct {
	ln     net.Listener
	caFile string
}

func startE2ELDAPSServer(t *testing.T) *e2eLDAPSServer {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "OTS E2E LDAPS CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)

	caFile := filepath.Join(t.TempDir(), "e2e-ldap-ca.pem")
	require.NoError(t, os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600))

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	require.NoError(t, err)
	leafKeyDER, err := x509.MarshalECPrivateKey(leafKey)
	require.NoError(t, err)

	cert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDER}),
	)
	require.NoError(t, err)

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	})
	require.NoError(t, err)

	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			wg.Go(func() { serveE2ELDAPSConn(conn) })
		}
	})
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return &e2eLDAPSServer{ln: ln, caFile: caFile}
}

func serveE2ELDAPSConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	users := map[string]struct {
		dn     string
		email  string
		groups []string
	}{
		"user1":   {dn: "uid=user1,ou=Users," + e2e4BaseDN, email: "user1@corp.example", groups: []string{"CN=" + e2eMultiCreatorGroup + ",OU=Groups," + e2e4BaseDN}},
		"user2":   {dn: "uid=user2,ou=Users," + e2e4BaseDN, email: "user2@corp.example", groups: []string{"CN=" + e2eMultiCreatorGroup + ",OU=Groups," + e2e4BaseDN}},
		"user3":   {dn: "uid=user3,ou=Users," + e2e4BaseDN, email: "user3@corp.example", groups: []string{"CN=" + e2eMultiCreatorGroup + ",OU=Groups," + e2e4BaseDN}},
		"user4":   {dn: "uid=user4,ou=Users," + e2e4BaseDN, email: "user4@corp.example", groups: []string{"CN=" + e2eMultiCreatorGroup + ",OU=Groups," + e2e4BaseDN}},
		"unknown": {dn: "uid=unknown,ou=Users," + e2e4BaseDN, email: "unknown@corp.example", groups: []string{"CN=" + e2eMultiCreatorGroup + ",OU=Groups," + e2e4BaseDN}},
	}

	for {
		pkt, err := ber.ReadPacket(conn)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				return
			}
			return
		}
		if len(pkt.Children) < 2 {
			return
		}
		msgID := pkt.Children[0].Value
		op := pkt.Children[1]

		switch op.Tag {
		case 0:
			dn := e2eBERString(op.Children[1])
			pw := e2eBERString(op.Children[2])
			if (dn == e2e4BindDN && pw == e2e4BindPass) || (strings.HasPrefix(dn, "uid=") && pw == e2e4LDAPPass) {
				writeE2ELDAPResult(conn, msgID, 1, 0)
			} else {
				writeE2ELDAPResult(conn, msgID, 1, 49)
			}
		case 2:
			return
		case 3:
			filter, _ := ldap.DecompileFilter(op.Children[6])
			for uid, u := range users {
				if filter == "(uid="+uid+")" {
					writeE2ELDAPSearchEntry(conn, msgID, u.dn, uid, u.email, u.groups)
				}
			}
			writeE2ELDAPResult(conn, msgID, 5, 0)
		default:
			writeE2ELDAPResult(conn, msgID, 5, 0)
		}
	}
}

func e2eBERString(pkt *ber.Packet) string {
	if pkt == nil {
		return ""
	}
	if len(pkt.ByteValue) > 0 {
		return string(pkt.ByteValue)
	}
	if pkt.Data != nil {
		return pkt.Data.String()
	}
	return ""
}

func writeE2ELDAPResult(conn net.Conn, msgID any, tag ber.Tag, code int64) {
	env := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAPMessage")
	env.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, msgID, "messageID"))
	res := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "Response")
	res.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, "resultCode"))
	res.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matchedDN"))
	res.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "diagnosticMessage"))
	env.AppendChild(res)
	_, _ = conn.Write(env.Bytes())
}

func writeE2ELDAPSearchEntry(conn net.Conn, msgID any, dn, uid, email string, memberOf []string) {
	env := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAPMessage")
	env.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, msgID, "messageID"))
	entry := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 4, nil, "SearchResultEntry")
	entry.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, dn, "objectName"))
	attrs := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "attributes")
	appendE2EAttr(attrs, "uid", []string{uid})
	appendE2EAttr(attrs, "mail", []string{email})
	appendE2EAttr(attrs, "memberOf", memberOf)
	entry.AppendChild(attrs)
	env.AppendChild(entry)
	_, _ = conn.Write(env.Bytes())
}

func appendE2EAttr(list *ber.Packet, name string, vals []string) {
	pa := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "PartialAttribute")
	pa.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, name, "type"))
	set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "vals")
	for _, v := range vals {
		set.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, v, "value"))
	}
	pa.AppendChild(set)
	list.AppendChild(pa)
}

func setup4ProviderE2EServer(t *testing.T) (srvURL, usersPath, auditPath string, idp *e2eMockOIDC) {
	t.Helper()
	idp = startE2EMockOIDC(t)
	idp.mu.Lock()
	idp.nextGroups = []string{e2eMultiCreatorGroup}
	idp.mu.Unlock()

	ldapSrv := startE2ELDAPSServer(t)
	keyFile, _, decodedKey := createSecretTestKeyFile(t)
	ctBind := encryptTestValue(t, decodedKey, e2e4BindPass)

	tmpDir := t.TempDir()
	usersPath = filepath.Join(tmpDir, "users.yaml")
	auditPath = filepath.Join(tmpDir, "audit.ndjson")
	iamPath := filepath.Join(tmpDir, "iam.yaml")

	pwHash, err := auth.HashPassword(e2eMultiPassword)
	require.NoError(t, err)
	la, err := auth.NewLocalAuthenticator(usersPath)
	require.NoError(t, err)
	require.NoError(t, la.AddUser(auth.UserRecord{Username: e2eMultiLocalUser, Provider: "local", Hash: pwHash, Groups: []string{e2eMultiCreatorGroup}}))
	require.NoError(t, la.AddUser(auth.UserRecord{Username: "user2", Provider: "ldap"}))
	require.NoError(t, la.AddUser(auth.UserRecord{Username: e2eMultiOIDCUser, Provider: "oidc", Groups: []string{e2eMultiCreatorGroup}}))
	require.NoError(t, la.AddUser(auth.UserRecord{Username: e2eMultiForwardAuthUser, Provider: "forwardauth", Groups: []string{e2eMultiCreatorGroup}}))
	require.NoError(t, la.SaveUsers())

	iamYAML := fmt.Sprintf(`iam:
  enabled: true
  masterKeyFile: %q
  requireEncryptedSecrets: true
  connector: ""
  usersFilePath: %q
  protectedEndpoints: ["/api/create", "/api/create/raw"]
  policy:
    defaultPolicy: "deny"
    allowedGroups: [%q]
  connectors:
    local:
      enabled: true
    ldap:
      enabled: true
      urls: ["ldaps://%s"]
      caFile: %q
      bindDn: %q
      bindPassword: %q
      userBaseDn: %q
      userFilter: "(uid=%%s)"
    oidc:
      enabled: true
      issuer: %q
      clientId: "ots-e2e"
    forwardauth:
      enabled: true
      trustedProxies: ["127.0.0.1"]
`, keyFile, usersPath, e2eMultiCreatorGroup, ldapSrv.ln.Addr().String(), ldapSrv.caFile, e2e4BindDN, ctBind, e2e4BaseDN, idp.server.URL)
	require.NoError(t, os.WriteFile(iamPath, []byte(iamYAML), 0o600))

	prevCfg, prevCust := cfg, cust
	t.Cleanup(func() {
		cfg = prevCfg
		cust = prevCust
	})
	cfg.IAMConfigFile = iamPath
	cfg.MasterKeyFile = keyFile
	cfg.EnableTLS = false
	cfg.LogRequests = false
	cust.TrustedProxies = []string{"127.0.0.1/32"}
	cust.ApplyFixes()

	resolved, exitCode, secErr := resolveStartupSecrets(cfg)
	require.NoError(t, secErr)
	require.Equal(t, ExitSuccess, exitCode)

	store := memory.New()
	api := NewAPI(store, testCollector)
	t.Cleanup(func() { _ = api.Close() })
	auditLog, err := audit.New(audit.Config{LogPath: auditPath, BufferSize: 64})
	require.NoError(t, err)
	t.Cleanup(func() { _ = auditLog.Close() })
	api.SetAuditLogger(auditLog)

	hdl, hdlExit, err := setupHTTPHandlerWithSecrets(api, resolved)
	require.NoError(t, err)
	require.Equal(t, ExitSuccess, hdlExit)

	srv := httptest.NewServer(hdl)
	t.Cleanup(srv.Close)
	return srv.URL, usersPath, auditPath, idp
}

func TestPhaseCFourProviderConcurrentE2E(t *testing.T) {
	srvURL, usersPath, auditPath, idp := setup4ProviderE2EServer(t)

	// 1. /api/settings reports all 4 providers in concurrent multi mode.
	respSettings := mustDoRequest(t, http.MethodGet, srvURL+"/api/settings", nil, nil)
	var settings struct {
		AuthProvider  string   `json:"authProvider"`
		AuthProviders []string `json:"authProviders"`
	}
	require.NoError(t, json.NewDecoder(respSettings.Body).Decode(&settings))
	_ = respSettings.Body.Close()
	assert.Equal(t, "multi", settings.AuthProvider)
	assert.Equal(t, []string{"local", "ldap", "oidc", "forwardauth"}, settings.AuthProviders)

	// 2. user2 (ldap) logs in via POST /api/auth/login -> ots_session creates secret, plus Basic Auth create.
	reqLogin, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srvURL+"/api/auth/login",
		bytes.NewBufferString(`{"username":"user2","password":`+fmt.Sprintf("%q", e2e4LDAPPass)+`}`))
	reqLogin.Header.Set("Content-Type", "application/json")
	reqLogin.Header.Set("Origin", srvURL)
	respLogin, err := http.DefaultClient.Do(reqLogin)
	require.NoError(t, err)
	_ = respLogin.Body.Close()
	require.Equal(t, http.StatusOK, respLogin.StatusCode)

	var ldapCookie *http.Cookie
	for _, c := range respLogin.Cookies() {
		if c.Name == auth.SessionCookieName && c.Value != "" {
			ldapCookie = c
		}
	}
	require.NotNil(t, ldapCookie)

	reqCreateLDAP, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srvURL+"/api/create/raw", strings.NewReader("ldap-session"))
	reqCreateLDAP.Header.Set("Origin", srvURL)
	reqCreateLDAP.AddCookie(ldapCookie)
	respCreateLDAP, err := http.DefaultClient.Do(reqCreateLDAP)
	require.NoError(t, err)
	_ = respCreateLDAP.Body.Close()
	assert.Equal(t, http.StatusCreated, respCreateLDAP.StatusCode)

	assertUnauthorizedFourProviderCases(t, srvURL)

	reqLDAPBasicOK := mustBasicRawRequest(t, srvURL, "user2", e2e4LDAPPass)
	respLDAPBasicOK, err := http.DefaultClient.Do(reqLDAPBasicOK)
	require.NoError(t, err)
	_ = respLDAPBasicOK.Body.Close()
	assert.Equal(t, http.StatusCreated, respLDAPBasicOK.StatusCode)

	assertFourProviderCrossMatrixAndLocal(t, srvURL, idp)
	verifyOTSCmdAgainstLiveLDAPS(t, srvURL, usersPath)

	// Disabling user2 in users.yaml immediately revokes /api/auth/me, active ots_session, and fresh logins.
	laDir, err := auth.NewLocalAuthenticator(usersPath)
	require.NoError(t, err)
	require.NoError(t, laDir.UpdateUsers(func(dir auth.UserDirectory) (auth.UserDirectory, error) {
		return auth.UpsertUser(dir, auth.UserRecord{Username: "user2", Provider: "ldap", Disabled: true}), nil
	}))
	assertDisabledUser2Revoked(t, srvURL, ldapCookie)

	verifyLDAPAuditEventRecorded(t, auditPath)
}

func assertFourProviderCrossMatrixAndLocal(t *testing.T, srvURL string, idp *e2eMockOIDC) {
	t.Helper()
	// user1 (local) allowed with local password on Basic & Login; denied via ForwardAuth and OIDC Bearer.
	reqLocalBasic := mustBasicRawRequest(t, srvURL, e2eMultiLocalUser, e2eMultiPassword)
	respLocalBasic, err := http.DefaultClient.Do(reqLocalBasic)
	require.NoError(t, err)
	_ = respLocalBasic.Body.Close()
	assert.Equal(t, http.StatusCreated, respLocalBasic.StatusCode)

	// user3 (oidc) allowed via PKCE + Bearer JWT; user4 (forwardauth) allowed via trusted proxy header.
	oidcCookie, oidcCode := completeE2EOIDCPKCEForUser(t, idp, srvURL, e2eMultiOIDCUser)
	require.Equal(t, http.StatusFound, oidcCode)
	require.NotNil(t, oidcCookie)
	reqCreateOIDC, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srvURL+"/api/create/raw", strings.NewReader("oidc-4p"))
	reqCreateOIDC.Header.Set("Origin", srvURL)
	reqCreateOIDC.AddCookie(oidcCookie)
	respOIDCCreate, err := http.DefaultClient.Do(reqCreateOIDC)
	require.NoError(t, err)
	_ = respOIDCCreate.Body.Close()
	assert.Equal(t, http.StatusCreated, respOIDCCreate.StatusCode)

	bearerTok := idp.signJWTWithGroupsAndUser("", "ots-e2e", []string{e2eMultiCreatorGroup}, e2eMultiOIDCUser)
	respBearerOK := mustDoRequest(t, http.MethodPost, srvURL+"/api/create/raw", map[string]string{"Authorization": "Bearer " + bearerTok}, strings.NewReader("oidc-bearer"))
	_ = respBearerOK.Body.Close()
	assert.Equal(t, http.StatusCreated, respBearerOK.StatusCode)

	respFwdOK := mustDoRequest(t, http.MethodPost, srvURL+"/api/create/raw", map[string]string{"Remote-User": e2eMultiForwardAuthUser}, strings.NewReader("fwd-4p"))
	_ = respFwdOK.Body.Close()
	assert.Equal(t, http.StatusCreated, respFwdOK.StatusCode)

	// Cross-provider rejections across all remaining pairs for user1, user2, user3, user4, unknown.
	for _, uname := range []string{e2eMultiLocalUser, "user2", e2eMultiOIDCUser, "unknown"} {
		rFwd := mustDoRequest(t, http.MethodPost, srvURL+"/api/create/raw", map[string]string{"Remote-User": uname}, strings.NewReader("x"))
		_ = rFwd.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, rFwd.StatusCode)
	}
	for _, uname := range []string{e2eMultiLocalUser, "user2", e2eMultiForwardAuthUser, "unknown"} {
		tok := idp.signJWTWithGroupsAndUser("", "ots-e2e", []string{e2eMultiCreatorGroup}, uname)
		rOIDC := mustDoRequest(t, http.MethodPost, srvURL+"/api/create/raw", map[string]string{"Authorization": "Bearer " + tok}, strings.NewReader("x"))
		_ = rOIDC.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, rOIDC.StatusCode)
	}
	for _, uname := range []string{e2eMultiOIDCUser, e2eMultiForwardAuthUser} {
		rBasic := mustBasicRawRequest(t, srvURL, uname, e2e4LDAPPass)
		resp, doErr := http.DefaultClient.Do(rBasic)
		require.NoError(t, doErr)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	}
}

func assertDisabledUser2Revoked(t *testing.T, srvURL string, ldapCookie *http.Cookie) {
	t.Helper()
	reqMe, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srvURL+"/api/auth/me", nil)
	reqMe.AddCookie(ldapCookie)
	respMe, err := http.DefaultClient.Do(reqMe)
	require.NoError(t, err)
	_ = respMe.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, respMe.StatusCode)

	reqRevoked, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srvURL+"/api/create/raw", strings.NewReader("revoked"))
	reqRevoked.Header.Set("Origin", srvURL)
	reqRevoked.AddCookie(ldapCookie)
	respRevoked, err := http.DefaultClient.Do(reqRevoked)
	require.NoError(t, err)
	_ = respRevoked.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, respRevoked.StatusCode)

	reqReLogin, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srvURL+"/api/auth/login",
		bytes.NewBufferString(`{"username":"user2","password":`+fmt.Sprintf("%q", e2e4LDAPPass)+`}`))
	reqReLogin.Header.Set("Content-Type", "application/json")
	reqReLogin.Header.Set("Origin", srvURL)
	respReLogin, err := http.DefaultClient.Do(reqReLogin)
	require.NoError(t, err)
	_ = respReLogin.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, respReLogin.StatusCode)
}

func verifyOTSCmdAgainstLiveLDAPS(t *testing.T, srvURL, usersPath string) {
	t.Helper()
	cliBin := filepath.Join(t.TempDir(), "ots-cli-test")
	if runtime.GOOS == "windows" {
		cliBin += ".exe"
	}
	buildCmd := exec.CommandContext(t.Context(), "go", "build", "-o", cliBin, ".") //#nosec:G204 -- Test binary build in cmd/ots-cli
	buildCmd.Dir = filepath.Join(".", "cmd", "ots-cli")
	outBuild, err := buildCmd.CombinedOutput()
	require.NoError(t, err, string(outBuild))

	// Provision user via ots-cli user add --provider ldap, then create+fetch using LDAP user2 Basic Auth.
	addCmd := exec.CommandContext(t.Context(), cliBin, "user", "add", "--username", "cli-ldap", "--provider", "ldap", "--groups", e2eMultiCreatorGroup, "--users-file", usersPath) //#nosec:G204 -- Test binary invocation
	outAdd, err := addCmd.CombinedOutput()
	require.NoError(t, err, string(outAdd))

	createCmd := exec.CommandContext(t.Context(), cliBin, "create", "-u", "user2:"+e2e4LDAPPass, "--instance", srvURL, "ldap-cli-payload") //#nosec:G204 -- Test binary invocation
	outCreate, err := createCmd.CombinedOutput()
	require.NoError(t, err, string(outCreate))
	assert.Contains(t, string(outCreate), "#")
}

func assertUnauthorizedFourProviderCases(t *testing.T, srvURL string) {
	t.Helper()
	for _, denied := range [][2]string{
		{"unknown", e2e4LDAPPass},
		{e2eMultiLocalUser, e2e4LDAPPass},
		{"user2", "WrongPass"},
	} {
		req := mustBasicRawRequest(t, srvURL, denied[0], denied[1])
		resp, doErr := http.DefaultClient.Do(req)
		require.NoError(t, doErr)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	}
}

func mustBasicRawRequest(t *testing.T, srvURL, user, pass string) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srvURL+"/api/create/raw", strings.NewReader("basic"))
	require.NoError(t, err)
	req.SetBasicAuth(user, pass)
	return req
}

func verifyLDAPAuditEventRecorded(t *testing.T, auditPath string) {
	t.Helper()
	require.Eventually(t, func() bool {
		raw, err := os.ReadFile(auditPath) //#nosec:G304 -- Test temp path
		if err != nil {
			return false
		}
		var sawLDAP, sawOIDC, sawFwd bool
		for line := range strings.SplitSeq(strings.TrimSpace(string(raw)), "\n") {
			var evt audit.Event
			if json.Unmarshal([]byte(line), &evt) == nil && evt.EventType == audit.EventSecretCreated {
				switch evt.Actor.AuthProvider {
				case "ldap":
					sawLDAP = true
				case "oidc":
					sawOIDC = true
				case "forwardauth":
					sawFwd = true
				}
			}
		}
		return sawLDAP && sawOIDC && sawFwd
	}, 3*time.Second, 25*time.Millisecond)
	_ = url.QueryEscape
}
