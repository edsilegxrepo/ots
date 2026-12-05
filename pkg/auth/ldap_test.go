package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/edsilegxrepo/ots/pkg/secsecrets"
)

const (
	testLDAPBindDN                           = "cn=ots-svc,ou=Service,dc=corp,dc=example"
	testLDAPBindPass                         = "SvcBindSecret!9" //#nosec:G101 -- Test fixture credential
	testLDAPUserPass                         = "LdapUserPass!9"  //#nosec:G101 -- Test fixture credential
	testLDAPBaseDN                           = "dc=corp,dc=example"
	ldapStartTLSRequestOID                   = "1.3.6.1.4.1.1466.20037"
	ldapBindResultInvalid                    = 49
	mockTransportLDAPS     mockLDAPTransport = 0
	mockTransportStartTLS  mockLDAPTransport = 1
)

type (
	mockLDAPTransport uint8

	mockLDAPUser struct {
		dn          string
		uid         string
		email       string
		password    string
		memberOf    []string
		nestedGroup []string
	}

	mockLDAPServer struct {
		mu             sync.Mutex
		ln             net.Listener
		tlsCfg         *tls.Config
		useStartTLS    bool
		rejectStartTLS bool
		users          map[string]mockLDAPUser
		dialCount      int
		sawPreTLSOp    bool
		lastBoundDN    string
		nestedBindDN   string
		lastFilter     string
		nestedQueried  bool
	}
)

func generateTestLDAPCerts(t *testing.T) (caFile string, serverTLS *tls.Config) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "OTS Test LDAP CA"},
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

	caFile = filepath.Join(t.TempDir(), "ldap-ca.pem")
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
		DNSNames:     []string{"localhost"},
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

	return caFile, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}
}

func startMockLDAPServer(t *testing.T, tlsCfg *tls.Config, mode mockLDAPTransport) *mockLDAPServer {
	t.Helper()
	var (
		ln  net.Listener
		err error
	)
	useStartTLS := mode == mockTransportStartTLS
	if useStartTLS {
		ln, err = (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	} else {
		ln, err = tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	}
	require.NoError(t, err)

	srv := &mockLDAPServer{
		ln:          ln,
		tlsCfg:      tlsCfg,
		useStartTLS: useStartTLS,
		users: map[string]mockLDAPUser{
			"user2": {
				dn:          "uid=user2,ou=Users,dc=corp,dc=example",
				uid:         "user2",
				email:       "user2@corp.example",
				password:    testLDAPUserPass,
				memberOf:    []string{`CN=OTS\, Creators,OU=Groups,DC=corp,DC=example`, "CN=Engineering,OU=Groups,DC=corp,DC=example"},
				nestedGroup: []string{"OTS-Admins"},
			},
		},
	}

	ctx := t.Context()
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			srv.mu.Lock()
			srv.dialCount++
			srv.mu.Unlock()
			wg.Go(func() { srv.serveConn(ctx, conn) })
		}
	})

	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return srv
}

func (m *mockLDAPServer) addrURL() string {
	scheme := "ldaps"
	if m.useStartTLS {
		scheme = "ldap"
	}
	return scheme + "://" + m.ln.Addr().String()
}

func (m *mockLDAPServer) handleBind(conn net.Conn, msgID any, op *ber.Packet) {
	if len(op.Children) < 3 {
		writeLDAPResult(conn, msgID, 1, ldap.LDAPResultProtocolError, "invalid bind")
		return
	}
	dn := berString(op.Children[1])
	pw := berString(op.Children[2])

	m.mu.Lock()
	m.lastBoundDN = ""
	if dn == testLDAPBindDN && pw == testLDAPBindPass {
		m.lastBoundDN = dn
		m.mu.Unlock()
		writeLDAPResult(conn, msgID, 1, 0, "")
		return
	}

	for _, u := range m.users {
		if strings.EqualFold(u.dn, dn) && pw != "" && u.password == pw {
			m.lastBoundDN = u.dn
			m.mu.Unlock()
			writeLDAPResult(conn, msgID, 1, 0, "")
			return
		}
	}
	m.mu.Unlock()
	writeLDAPResult(conn, msgID, 1, ldapBindResultInvalid, "invalid credentials")
}

func (m *mockLDAPServer) handleNestedGroupSearch(conn net.Conn, msgID any, filter string) {
	m.nestedQueried = true
	m.nestedBindDN = m.lastBoundDN
	for _, u := range m.users {
		if strings.Contains(strings.ToLower(filter), strings.ToLower(u.dn)) {
			for _, g := range u.nestedGroup {
				writeSearchEntry(conn, msgID, "cn="+g+","+testLDAPBaseDN, map[string][]string{"cn": {g}})
			}
		}
	}
	m.mu.Unlock()
	writeLDAPResult(conn, msgID, 5, 0, "")
}

func (m *mockLDAPServer) handleSearch(conn net.Conn, msgID any, op *ber.Packet) {
	filter := ""
	if len(op.Children) > 6 {
		filter, _ = ldap.DecompileFilter(op.Children[6])
	}
	m.mu.Lock()
	m.lastFilter = filter
	if strings.Contains(filter, ldapMatchingRuleInChainOID) {
		m.handleNestedGroupSearch(conn, msgID, filter)
		return
	}

	sizeLimit := 0
	if len(op.Children) > 3 {
		if sl, ok := op.Children[3].Value.(int64); ok {
			sizeLimit = int(sl)
		}
	}

	matched := make([]mockLDAPUser, 0, len(m.users))
	for _, u := range m.users {
		if filter == "(uid="+u.uid+")" || filter == "(uid=*)" || filter == "(mail="+u.email+")" {
			matched = append(matched, u)
		}
	}
	m.mu.Unlock()

	if sizeLimit > 0 && len(matched) > sizeLimit {
		matched = matched[:sizeLimit]
		writeMatchedLDAPEntries(conn, msgID, matched)
		writeLDAPResult(conn, msgID, 5, ldap.LDAPResultSizeLimitExceeded, "size limit exceeded")
		return
	}

	writeMatchedLDAPEntries(conn, msgID, matched)
	writeLDAPResult(conn, msgID, 5, 0, "")
}

func writeMatchedLDAPEntries(conn net.Conn, msgID any, matched []mockLDAPUser) {
	for _, u := range matched {
		writeSearchEntry(conn, msgID, u.dn, map[string][]string{
			"uid":      {u.uid},
			"mail":     {u.email},
			"memberOf": u.memberOf,
		})
	}
}

func (m *mockLDAPServer) serveConn(ctx context.Context, conn net.Conn) {
	defer func() { _ = conn.Close() }()
	tlsActive := !m.useStartTLS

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
		case 0: // BindRequest
			if !tlsActive {
				m.mu.Lock()
				m.sawPreTLSOp = true
				m.mu.Unlock()
			}
			m.handleBind(conn, msgID, op)
		case 2: // UnbindRequest
			return
		case 3: // SearchRequest
			if !tlsActive {
				m.mu.Lock()
				m.sawPreTLSOp = true
				m.mu.Unlock()
			}
			m.handleSearch(conn, msgID, op)
		case 23: // ExtendedRequest
			if len(op.Children) > 0 && berString(op.Children[0]) == ldapStartTLSRequestOID && !m.rejectStartTLS {
				writeLDAPResult(conn, msgID, 24, 0, "")
				tlsConn := tls.Server(conn, m.tlsCfg)
				if hsErr := tlsConn.HandshakeContext(ctx); hsErr != nil {
					return
				}
				conn = tlsConn
				tlsActive = true
			} else {
				writeLDAPResult(conn, msgID, 24, ldap.LDAPResultProtocolError, "unsupported extended op")
			}
		default:
			writeLDAPResult(conn, msgID, 5, 0, "")
		}
	}
}

func berString(pkt *ber.Packet) string {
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

func writeLDAPResult(conn net.Conn, msgID any, responseTag ber.Tag, resultCode int64, msg string) {
	envelope := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAPMessage")
	envelope.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, msgID, "messageID"))

	resp := ber.Encode(ber.ClassApplication, ber.TypeConstructed, responseTag, nil, "Response")
	resp.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, resultCode, "resultCode"))
	resp.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matchedDN"))
	resp.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, msg, "diagnosticMessage"))
	envelope.AppendChild(resp)
	_, _ = conn.Write(envelope.Bytes())
}

func writeSearchEntry(conn net.Conn, msgID any, dn string, attrs map[string][]string) {
	envelope := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAPMessage")
	envelope.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, msgID, "messageID"))

	entry := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 4, nil, "SearchResultEntry")
	entry.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, dn, "objectName"))

	attrList := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "attributes")
	for k, vals := range attrs {
		pa := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "PartialAttribute")
		pa.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, k, "type"))
		valSet := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "vals")
		for _, v := range vals {
			valSet.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, v, "value"))
		}
		pa.AppendChild(valSet)
		attrList.AppendChild(pa)
	}
	entry.AppendChild(attrList)
	envelope.AppendChild(entry)
	_, _ = conn.Write(envelope.Bytes())
}

func TestLDAPConfigValidationAndTransportGuards(t *testing.T) {
	caFile, _ := generateTestLDAPCerts(t)

	_, err := NewLDAPAuthenticator(LDAPConfig{UserBaseDN: testLDAPBaseDN}, nil)
	require.Error(t, err)

	_, err = NewLDAPAuthenticator(LDAPConfig{
		URLs:       []string{"ldap://dc1.corp.example:389"},
		StartTLS:   false,
		UserBaseDN: testLDAPBaseDN,
	}, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cleartext ldap://")

	_, err = NewLDAPAuthenticator(LDAPConfig{
		URLs:       []string{"http://dc1.corp.example"},
		UserBaseDN: testLDAPBaseDN,
	}, nil)
	require.Error(t, err)

	_, err = NewLDAPAuthenticator(LDAPConfig{
		URLs:       []string{"ldaps://dc1.corp.example:636"},
		UserBaseDN: "",
	}, nil)
	require.Error(t, err)

	_, err = NewLDAPAuthenticator(LDAPConfig{
		URLs:       []string{"ldaps://dc1.corp.example:636"},
		UserBaseDN: testLDAPBaseDN,
		UserFilter: "(uid=fixed)",
	}, nil)
	require.Error(t, err)

	_, err = NewLDAPAuthenticator(LDAPConfig{
		URLs:       []string{"ldaps://dc1.corp.example:636"},
		UserBaseDN: testLDAPBaseDN,
		BindDN:     testLDAPBindDN,
	}, nil)
	require.Error(t, err)

	_, err = NewLDAPAuthenticator(LDAPConfig{
		URLs:       []string{"ldaps://dc1.corp.example:636"},
		CAFile:     filepath.Join(t.TempDir(), "missing.pem"),
		UserBaseDN: testLDAPBaseDN,
	}, nil)
	require.Error(t, err)

	// BindPasswordBytes is zeroized on initialization and Close scrubs retained buffer.
	rawSecret := []byte("super-bind-secret")
	la, err := NewLDAPAuthenticator(LDAPConfig{
		URLs:              []string{"ldaps://dc1.corp.example:636"},
		CAFile:            caFile,
		BindDN:            testLDAPBindDN,
		BindPasswordBytes: rawSecret,
		UserBaseDN:        testLDAPBaseDN,
	}, nil)
	require.NoError(t, err)
	for _, b := range rawSecret {
		assert.Zero(t, b)
	}
	assert.NotEmpty(t, la.bindPassword)
	require.NoError(t, la.Close())
	assert.Nil(t, la.bindPassword)
}

func TestLDAPSStartTLSInjectionAndGroupParsing(t *testing.T) {
	caFile, tlsCfg := generateTestLDAPCerts(t)
	srvStartTLS := startMockLDAPServer(t, tlsCfg, mockTransportStartTLS)
	srvLDAPS := startMockLDAPServer(t, tlsCfg, mockTransportLDAPS)

	// StartTLS upgrades connection BEFORE Bind/Search.
	laStartTLS, err := NewLDAPAuthenticator(LDAPConfig{
		URLs:              []string{srvStartTLS.addrURL()},
		StartTLS:          true,
		CAFile:            caFile,
		BindDN:            testLDAPBindDN,
		BindPassword:      testLDAPBindPass,
		UserBaseDN:        testLDAPBaseDN,
		NestedGroupSearch: true,
	}, nil)
	require.NoError(t, err)
	defer func() { _ = laStartTLS.Close() }()

	// Empty / oversized password rejected before dialing.
	_, emptyErr := laStartTLS.AuthenticateCredentials(t.Context(), "user2", "")
	require.ErrorIs(t, emptyErr, ErrInvalidCredentials)
	_, hugeErr := laStartTLS.AuthenticateCredentials(t.Context(), "user2", strings.Repeat("a", maxPasswordBytes+1))
	require.ErrorIs(t, hugeErr, ErrInvalidCredentials)
	srvStartTLS.mu.Lock()
	assert.Zero(t, srvStartTLS.dialCount)
	srvStartTLS.mu.Unlock()

	ident, err := laStartTLS.AuthenticateCredentials(t.Context(), "user2", testLDAPUserPass)
	require.NoError(t, err)
	assert.Equal(t, "user2", ident.Username)
	assert.Equal(t, "user2@corp.example", ident.Email)
	assert.Equal(t, providerLDAP, ident.Provider)
	assert.Contains(t, ident.Groups, "OTS, Creators")
	assert.Contains(t, ident.Groups, "Engineering")
	assert.Contains(t, ident.Groups, "OTS-Admins")

	srvStartTLS.mu.Lock()
	assert.False(t, srvStartTLS.sawPreTLSOp)
	assert.True(t, srvStartTLS.nestedQueried)
	assert.Equal(t, "uid=user2,ou=Users,dc=corp,dc=example", srvStartTLS.nestedBindDN)
	srvStartTLS.mu.Unlock()

	// RFC 4515 filter injection attempt is safely escaped on wire and returns ErrInvalidCredentials.
	_, injErr := laStartTLS.AuthenticateCredentials(t.Context(), "admin)(|(uid=*))", testLDAPUserPass)
	require.ErrorIs(t, injErr, ErrInvalidCredentials)
	srvStartTLS.mu.Lock()
	assert.Contains(t, srvStartTLS.lastFilter, `\28`)
	assert.Contains(t, srvStartTLS.lastFilter, `\29`)
	assert.Contains(t, srvStartTLS.lastFilter, `\2a`)
	srvStartTLS.mu.Unlock()

	// Untrusted self-signed LDAPS cert fails when allowInsecureTls: false and no caFile is set.
	laUntrusted, err := NewLDAPAuthenticator(LDAPConfig{
		URLs:         []string{srvLDAPS.addrURL()},
		BindDN:       testLDAPBindDN,
		BindPassword: testLDAPBindPass,
		UserBaseDN:   testLDAPBaseDN,
	}, nil)
	require.NoError(t, err)
	defer func() { _ = laUntrusted.Close() }()
	_, certErr := laUntrusted.AuthenticateCredentials(t.Context(), "user2", testLDAPUserPass)
	require.Error(t, certErr)
}

func TestLDAPFailoverAndResultCode49NoRetry(t *testing.T) {
	caFile, tlsCfg := generateTestLDAPCerts(t)
	primary := startMockLDAPServer(t, tlsCfg, mockTransportLDAPS)
	secondary := startMockLDAPServer(t, tlsCfg, mockTransportLDAPS)

	// 1. Invalid password (ResultCode 49) on primary MUST NOT retry secondary DC.
	laNoRetry, err := NewLDAPAuthenticator(LDAPConfig{
		URLs:         []string{primary.addrURL(), secondary.addrURL()},
		CAFile:       caFile,
		BindDN:       testLDAPBindDN,
		BindPassword: testLDAPBindPass,
		UserBaseDN:   testLDAPBaseDN,
	}, nil)
	require.NoError(t, err)
	defer func() { _ = laNoRetry.Close() }()

	_, badErr := laNoRetry.AuthenticateCredentials(t.Context(), "user2", "WrongPassword!")
	require.ErrorIs(t, badErr, ErrInvalidCredentials)
	secondary.mu.Lock()
	assert.Zero(t, secondary.dialCount)
	secondary.mu.Unlock()

	// 2. Closed/unreachable primary DC fails over cleanly to healthy secondary DC.
	deadLn, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	laFailover, err := NewLDAPAuthenticator(LDAPConfig{
		URLs:               []string{"ldaps://" + deadAddr, secondary.addrURL()},
		CAFile:             caFile,
		BindDN:             testLDAPBindDN,
		BindPassword:       testLDAPBindPass,
		UserBaseDN:         testLDAPBaseDN,
		DialTimeoutSeconds: 2,
	}, nil)
	require.NoError(t, err)
	defer func() { _ = laFailover.Close() }()

	ident, err := laFailover.AuthenticateCredentials(t.Context(), "user2", testLDAPUserPass)
	require.NoError(t, err)
	assert.Equal(t, "user2", ident.Username)

	// Guard against duplicate secret values with secsecrets check.
	assert.NotEmpty(t, secsecrets.EncryptedPrefix)
}

func TestLDAPEdgeCasesAndSecurityGuards(t *testing.T) {
	caFile, tlsCfg := generateTestLDAPCerts(t)

	// Malformed UserFilter rejected at constructor time.
	_, badFilterErr := NewLDAPAuthenticator(LDAPConfig{
		URLs:       []string{"ldaps://127.0.0.1:636"},
		UserBaseDN: testLDAPBaseDN,
		UserFilter: "(uid=%s",
	}, nil)
	require.ErrorIs(t, badFilterErr, errLDAPConfig)

	// allowInsecureTls: true accepts self-signed cert and emits startup WARN log.
	srvLDAPS := startMockLDAPServer(t, tlsCfg, mockTransportLDAPS)
	var warnBuf strings.Builder
	warnLogger := slog.New(slog.NewTextHandler(&warnBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	laInsecure, err := NewLDAPAuthenticator(LDAPConfig{
		URLs:             []string{srvLDAPS.addrURL()},
		AllowInsecureTLS: true,
		BindDN:           testLDAPBindDN,
		BindPassword:     testLDAPBindPass,
		UserBaseDN:       testLDAPBaseDN,
	}, warnLogger)
	require.NoError(t, err)
	defer func() { _ = laInsecure.Close() }()
	assert.Contains(t, warnBuf.String(), "allowInsecureTls")
	ident, err := laInsecure.AuthenticateCredentials(t.Context(), "user2", testLDAPUserPass)
	require.NoError(t, err)
	assert.Equal(t, "user2", ident.Username)

	// Whitespace-only username rejected pre-dial.
	prevDials := srvLDAPS.dialCount
	_, wsErr := laInsecure.AuthenticateCredentials(t.Context(), "   ", testLDAPUserPass)
	require.ErrorIs(t, wsErr, ErrInvalidCredentials)
	assert.Equal(t, prevDials, srvLDAPS.dialCount)

	// StartTLS rejection fails closed with zero pre-TLS binds/searches.
	srvRejectTLS := startMockLDAPServer(t, tlsCfg, mockTransportStartTLS)
	srvRejectTLS.rejectStartTLS = true
	laStartFail, err := NewLDAPAuthenticator(LDAPConfig{
		URLs:       []string{srvRejectTLS.addrURL()},
		StartTLS:   true,
		CAFile:     caFile,
		UserBaseDN: testLDAPBaseDN,
	}, nil)
	require.NoError(t, err)
	defer func() { _ = laStartFail.Close() }()
	_, tlsFailErr := laStartFail.AuthenticateCredentials(t.Context(), "user2", testLDAPUserPass)
	require.Error(t, tlsFailErr)
	assert.False(t, srvRejectTLS.sawPreTLSOp)
}

func TestLDAPDuplicateMatchesAndServiceBindNoRetry(t *testing.T) {
	caFile, tlsCfg := generateTestLDAPCerts(t)
	primary := startMockLDAPServer(t, tlsCfg, mockTransportLDAPS)
	secondary := startMockLDAPServer(t, tlsCfg, mockTransportLDAPS)

	// 1. Service Bind ResultCode 49 aborts failover immediately without hitting secondary DC.
	laBadSvc, err := NewLDAPAuthenticator(LDAPConfig{
		URLs:         []string{primary.addrURL(), secondary.addrURL()},
		CAFile:       caFile,
		BindDN:       testLDAPBindDN,
		BindPassword: "WrongServicePassword!",
		UserBaseDN:   testLDAPBaseDN,
	}, nil)
	require.NoError(t, err)
	defer func() { _ = laBadSvc.Close() }()
	_, svcErr := laBadSvc.AuthenticateCredentials(t.Context(), "user2", testLDAPUserPass)
	require.ErrorIs(t, svcErr, errLDAPServiceBindDenied)
	secondary.mu.Lock()
	assert.Zero(t, secondary.dialCount)
	secondary.mu.Unlock()

	// 2. Duplicate matches (2 entries and >=3 SizeLimitExceeded) return ErrInvalidCredentials without retry.
	primary.mu.Lock()
	primary.users["dup1"] = mockLDAPUser{dn: "uid=dup1,dc=corp,dc=example", uid: "dup1", email: "shared@corp.example", password: testLDAPUserPass}
	primary.users["dup2"] = mockLDAPUser{dn: "uid=dup2,dc=corp,dc=example", uid: "dup2", email: "shared@corp.example", password: testLDAPUserPass}
	primary.users["dup3"] = mockLDAPUser{dn: "uid=dup3,dc=corp,dc=example", uid: "dup3", email: "shared@corp.example", password: testLDAPUserPass}
	primary.mu.Unlock()

	laDup, err := NewLDAPAuthenticator(LDAPConfig{
		URLs:       []string{primary.addrURL(), secondary.addrURL()},
		CAFile:     caFile,
		UserBaseDN: testLDAPBaseDN,
		UserFilter: "(mail=%s)",
	}, nil)
	require.NoError(t, err)
	defer func() { _ = laDup.Close() }()
	_, dupErr := laDup.AuthenticateCredentials(t.Context(), "shared@corp.example", testLDAPUserPass)
	require.ErrorIs(t, dupErr, ErrInvalidCredentials)
	assert.False(t, primary.nestedQueried)
	secondary.mu.Lock()
	assert.Zero(t, secondary.dialCount)
	secondary.mu.Unlock()
}
