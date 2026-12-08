package e2eprep

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/edsilegxrepo/secretprotector/pkg/libsecsecrets"
	"golang.org/x/crypto/argon2"
)

const rsaJWKSBits = 2048

// Generate writes ephemeral CA/leaf TLS certificates, 0400 SecretProtector master key,
// encrypted secrets, LDIF, Authelia, Redis, Mailpit, and .env.e2e configs into outDir.
func Generate(ctx context.Context, outDir string, _ Options) (*Manifest, error) {
	if err := prepareDirs(outDir); err != nil {
		return nil, err
	}

	m := &Manifest{
		Dir:          outDir,
		LDAPBindDN:   "cn=ots-svc,dc=corp,dc=example",
		LDAPBaseDN:   "dc=corp,dc=example",
		OIDCClientID: "ots-e2e",
		SMTPUser:     "otsmailer",
	}
	if err := populatePorts(ctx, m); err != nil {
		return nil, err
	}
	if err := generateTLSAndRSA(outDir, m); err != nil {
		return nil, err
	}
	if err := populateAndEncryptSecrets(ctx, outDir, m); err != nil {
		return nil, err
	}
	if err := writeServiceConfigs(outDir, m); err != nil {
		return nil, err
	}

	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshaling manifest: %w", err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "manifest.json"), raw, fileModePrivate); err != nil {
		return nil, fmt.Errorf("writing manifest.json: %w", err)
	}
	if err := prepareEphemeralDockerConfig(outDir); err != nil {
		return nil, err
	}
	return m, nil
}

func prepareDirs(outDir string) error {
	for _, sub := range []struct {
		rel  string
		mode os.FileMode
	}{
		{"", dirModePublic},
		{"certs", dirModePublic},
		{"ldap", dirModePublic},
		{"authelia", dirModePublic},
		{"redis", dirModePublic},
		{"mailpit", dirModePublic},
		{"secrets", dirModePrivate},
		{"docker-config", dirModePrivate},
	} {
		if err := os.MkdirAll(filepath.Join(outDir, sub.rel), sub.mode); err != nil {
			return fmt.Errorf("creating dir %q: %w", sub.rel, err)
		}
	}
	return nil
}

func populatePorts(ctx context.Context, m *Manifest) error {
	used := make(map[int]struct{})
	var err error
	for _, slot := range []*int{
		&m.AutheliaPort,
		&m.OTSCallbackPort,
		&m.RedisMasterPort,
		&m.RedisReplicaPort,
		&m.RedisSentinelPort,
	} {
		*slot, err = pickFreePort(ctx, used)
		if err != nil {
			return err
		}
	}
	for i := range m.RedisClusterPorts {
		m.RedisClusterPorts[i], err = pickClusterPortPair(ctx, used)
		if err != nil {
			return err
		}
	}
	m.AutheliaBaseURL = fmt.Sprintf("https://127.0.0.1:%d", m.AutheliaPort)
	m.OTSCallbackURL = fmt.Sprintf("http://127.0.0.1:%d/api/auth/oidc/callback", m.OTSCallbackPort)
	return nil
}

func generateTLSAndRSA(outDir string, m *Manifest) error {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generating CA key: %w", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "OTS E2E Ephemeral CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(certValidHours * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return fmt.Errorf("creating CA cert: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return fmt.Errorf("parsing CA cert: %w", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generating leaf key: %w", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(certValidHours * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		DNSNames: []string{
			"localhost", "openldap-1", "openldap-2",
			"authelia", "mailpit", "redis-standalone",
		},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		return fmt.Errorf("creating server cert: %w", err)
	}
	leafKeyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return fmt.Errorf("marshaling leaf key: %w", err)
	}

	m.CAFile = filepath.Join(outDir, "certs", "ca.crt")
	m.ServerCertFile = filepath.Join(outDir, "certs", "server.crt")
	m.ServerKeyFile = filepath.Join(outDir, "certs", "server.key")

	rsaKey, err := rsa.GenerateKey(rand.Reader, rsaJWKSBits)
	if err != nil {
		return fmt.Errorf("generating OIDC RSA key: %w", err)
	}
	rsaPKCS8, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		return fmt.Errorf("marshaling OIDC RSA key: %w", err)
	}

	writes := []struct {
		path string
		data []byte
		mode os.FileMode
	}{
		{m.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), fileModePublic},
		{m.ServerCertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), fileModePublic},
		{m.ServerKeyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDER}), fileModePublic},
		{filepath.Join(outDir, "certs", "dhparam.pem"), rfc3526DH2048PEM(), fileModePublic},
		{filepath.Join(outDir, "authelia", "oidc.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rsaPKCS8}), fileModePublic},
	}
	for _, w := range writes {
		if err := os.WriteFile(w.path, w.data, w.mode); err != nil { //#nosec G306 -- Ephemeral container mount cert material
			return fmt.Errorf("writing %s: %w", w.path, err)
		}
	}
	return nil
}

func populateAndEncryptSecrets(ctx context.Context, outDir string, m *Manifest) error {
	rawKey := make([]byte, masterKeyBytes)
	if _, err := rand.Read(rawKey); err != nil {
		return fmt.Errorf("generating master key: %w", err)
	}
	m.MasterKeyFile = filepath.Join(outDir, "secrets", "master.key")
	keyText := hex.EncodeToString(rawKey) + "\n"
	if err := os.WriteFile(m.MasterKeyFile, []byte(keyText), fileModeKey); err != nil {
		return fmt.Errorf("writing master.key: %w", err)
	}

	for _, pair := range []struct {
		prefix string
		plain  *string
		enc    *string
	}{
		{"LdapUser!", &m.LDAPUserPassword, nil},
		{"LdapBind!", &m.LDAPBindPasswordPlain, &m.LDAPBindPasswordEnc},
		{"RedisPw!", &m.RedisPasswordPlain, &m.RedisPasswordEnc},
		{"OidcUser!", &m.OIDCUserPassword, nil},
		{"FwdUser!", &m.FwdUserPassword, nil},
		{"OidcSec!", &m.OIDCClientSecretPlain, &m.OIDCClientSecretEnc},
		{"SmtpPw!", &m.SMTPPasswordPlain, &m.SMTPPasswordEnc},
		{"NotifySec!", &m.NotifySigningSecretPlain, &m.NotifySigningSecretEnc},
		{"RcptSec!", &m.ReceiptSigningSecretPlain, &m.ReceiptSigningSecretEnc},
	} {
		val, err := randomSecret(pair.prefix)
		if err != nil {
			return err
		}
		*pair.plain = val
		if pair.enc != nil {
			ct, encErr := libsecsecrets.Encrypt(ctx, val, rawKey)
			if encErr != nil {
				return fmt.Errorf("encrypting secret %s: %w", pair.prefix, encErr)
			}
			*pair.enc = ct
		}
	}
	return nil
}

func writeServiceConfigs(outDir string, m *Manifest) error {
	user3Hash, err := hashArgon2idPHC(m.OIDCUserPassword)
	if err != nil {
		return err
	}
	user4Hash, err := hashArgon2idPHC(m.FwdUserPassword)
	if err != nil {
		return err
	}

	autheliaCfg, err := renderAutheliaConfig(m)
	if err != nil {
		return err
	}
	autheliaUsers := renderAutheliaUsers(user3Hash, user4Hash)
	ldif := renderOpenLDAPLDIF(m)
	sentinelConf := renderSentinelConf(m)

	files := []struct {
		rel  string
		body string
		mode os.FileMode
	}{
		{"ldap/01-bootstrap.ldif", ldif, fileModePublic},
		{"authelia/configuration.yml", autheliaCfg, fileModePublic},
		{"authelia/users_database.yml", autheliaUsers, fileModePublic},
		{"redis/sentinel.conf", sentinelConf, fileModePublic},
		{"mailpit/auth.txt", fmt.Sprintf("%s:%s\n", m.SMTPUser, m.SMTPPasswordPlain), fileModePublic},
	}
	for i, p := range m.RedisClusterPorts {
		files = append(files, struct {
			rel  string
			body string
			mode os.FileMode
		}{
			fmt.Sprintf("redis/cluster-%d.conf", i+1),
			renderClusterConf(i+1, p, m.RedisPasswordPlain),
			fileModePublic,
		})
	}
	m.OTSE2EEnvFile = filepath.Join(outDir, ".env.e2e")
	files = append(files, struct {
		rel  string
		body string
		mode os.FileMode
	}{".env.e2e", renderComposeDotEnv(outDir, m), fileModePrivate})

	for _, f := range files {
		full := filepath.Join(outDir, f.rel)
		if err := os.WriteFile(full, []byte(f.body), f.mode); err != nil { //#nosec G306 -- Ephemeral container mount configs
			return fmt.Errorf("writing %s: %w", f.rel, err)
		}
	}
	return nil
}

func hashArgon2idPHC(password string) (string, error) {
	salt := make([]byte, argon2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("reading argon2 salt: %w", err)
	}
	hash := argon2.IDKey([]byte(password), salt, argon2Time, argon2MemKiB, argon2Threads, argon2KeyLen)
	return fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		argon2MemKiB,
		argon2Time,
		argon2Threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	), nil
}

func renderOpenLDAPLDIF(m *Manifest) string {
	return strings.Join([]string{
		"dn: ou=Users," + m.LDAPBaseDN,
		"objectClass: organizationalUnit",
		"ou: Users",
		"",
		"dn: ou=Groups," + m.LDAPBaseDN,
		"objectClass: organizationalUnit",
		"ou: Groups",
		"",
		"dn: uid=user2,ou=Users," + m.LDAPBaseDN,
		"objectClass: inetOrgPerson",
		"cn: User Two",
		"sn: Two",
		"uid: user2",
		"mail: user2@corp.example",
		"userPassword: " + m.LDAPUserPassword,
		"",
		"dn: cn=OTS-Admins,ou=Groups," + m.LDAPBaseDN,
		"objectClass: groupOfUniqueNames",
		"cn: OTS-Admins",
		"uniqueMember: uid=user2,ou=Users," + m.LDAPBaseDN,
		"",
		"dn: cn=OTS-Creators,ou=Groups," + m.LDAPBaseDN,
		"objectClass: groupOfUniqueNames",
		"cn: OTS-Creators",
		"uniqueMember: uid=user2,ou=Users," + m.LDAPBaseDN,
		"",
	}, "\n")
}

func renderAutheliaConfig(m *Manifest) (string, error) {
	oidcPEM, err := os.ReadFile(filepath.Join(m.Dir, "authelia", "oidc.pem")) //#nosec G304 -- Path generated inside outDir
	if err != nil {
		return "", fmt.Errorf("reading authelia oidc key: %w", err)
	}
	sessSec, err := randomSecret("sess")
	if err != nil {
		return "", err
	}
	jwtSec, err := randomSecret("jwt")
	if err != nil {
		return "", err
	}
	storKey, err := randomSecret("stor")
	if err != nil {
		return "", err
	}
	hmacSec, err := randomSecret("hmac")
	if err != nil {
		return "", err
	}

	indentedPEM := "          " + strings.ReplaceAll(strings.TrimSpace(string(oidcPEM)), "\n", "\n          ")
	return fmt.Sprintf(`theme: light
server:
  address: 'tcp://0.0.0.0:%d'
  tls:
    certificate: '/certs/server.crt'
    key: '/certs/server.key'
  endpoints:
    authz:
      forward-auth:
        implementation: 'ForwardAuth'
log:
  level: info
identity_validation:
  reset_password:
    jwt_secret: %q
authentication_backend:
  file:
    path: '/config/users_database.yml'
    password:
      algorithm: argon2
      argon2:
        variant: argon2id
        iterations: 1
        memory: 65536
        parallelism: 2
access_control:
  default_policy: two_factor
  rules:
    - domain: '127.0.0.1'
      policy: one_factor
    - domain: 'ots.local.gd'
      policy: one_factor
session:
  name: 'authelia_session'
  secret: %q
  cookies:
    - domain: '127.0.0.1'
      authelia_url: %q
storage:
  encryption_key: %q
  local:
    path: '/tmp/authelia-db.sqlite3'
notifier:
  filesystem:
    filename: '/tmp/authelia-notification.txt'
identity_providers:
  oidc:
    hmac_secret: %q
    jwks:
      - key_id: 'e2e-k1'
        algorithm: 'RS256'
        use: 'sig'
        key: |
%s
    clients:
      - client_id: %q
        client_name: 'OTS Container E2E'
        client_secret: '$plaintext$%s'
        public: false
        authorization_policy: 'one_factor'
        consent_mode: 'implicit'
        redirect_uris:
          - %q
        scopes: ['openid', 'profile', 'email', 'groups']
        response_types: ['code']
        grant_types: ['authorization_code']
        token_endpoint_auth_method: 'client_secret_basic'
`,
		m.AutheliaPort, jwtSec, sessSec, m.AutheliaBaseURL, storKey, hmacSec, indentedPEM,
		m.OIDCClientID, m.OIDCClientSecretPlain, m.OTSCallbackURL,
	), nil
}

func renderAutheliaUsers(user3Hash, user4Hash string) string {
	return fmt.Sprintf(`users:
  user3:
    disabled: false
    displayname: "User Three"
    password: %q
    email: "user3@example.com"
    groups:
      - OTS-Creators
      - OTS-Admins
  user4:
    disabled: false
    displayname: "User Four"
    password: %q
    email: "user4@example.com"
    groups:
      - OTS-Creators
`, user3Hash, user4Hash)
}

func renderSentinelConf(m *Manifest) string {
	return fmt.Sprintf(`port %d
sentinel resolve-hostnames no
sentinel announce-hostnames no
sentinel announce-ip 127.0.0.1
sentinel announce-port %d
sentinel monitor ots-master 127.0.0.1 %d 1
sentinel down-after-milliseconds ots-master 1500
sentinel failover-timeout ots-master 5000
sentinel auth-pass ots-master %s
requirepass %s
`, m.RedisSentinelPort, m.RedisSentinelPort, m.RedisMasterPort, m.RedisPasswordPlain, m.RedisPasswordPlain)
}

func renderClusterConf(idx, port int, pass string) string {
	return fmt.Sprintf(`port %d
dir /tmp
dbfilename dump-%d.rdb
cluster-enabled yes
cluster-config-file /tmp/nodes-%d.conf
cluster-node-timeout 3000
cluster-announce-ip 127.0.0.1
cluster-announce-port %d
cluster-announce-bus-port %d
requirepass %s
masterauth %s
`, port, idx, idx, port, port+clusterBusOff, pass, pass)
}

func renderComposeDotEnv(outDir string, m *Manifest) string {
	return strings.Join([]string{
		fmt.Sprintf("OTS_E2E_DIR=%s", outDir),
		fmt.Sprintf("OTS_E2E_REDIS_PASS=%s", m.RedisPasswordPlain),
		fmt.Sprintf("OTS_E2E_LDAP_BIND_PASS=%s", m.LDAPBindPasswordPlain),
		fmt.Sprintf("OTS_E2E_AUTHELIA_PORT=%d", m.AutheliaPort),
		fmt.Sprintf("OTS_E2E_REDIS_MASTER_PORT=%d", m.RedisMasterPort),
		fmt.Sprintf("OTS_E2E_REDIS_REPLICA_PORT=%d", m.RedisReplicaPort),
		fmt.Sprintf("OTS_E2E_REDIS_SENTINEL_PORT=%d", m.RedisSentinelPort),
		fmt.Sprintf("OTS_E2E_CLUSTER_PORT_1=%d", m.RedisClusterPorts[0]),
		fmt.Sprintf("OTS_E2E_CLUSTER_PORT_2=%d", m.RedisClusterPorts[1]),
		fmt.Sprintf("OTS_E2E_CLUSTER_PORT_3=%d", m.RedisClusterPorts[2]),
		fmt.Sprintf("OTS_E2E_CLUSTER_BUS_1=%d", m.RedisClusterPorts[0]+clusterBusOff),
		fmt.Sprintf("OTS_E2E_CLUSTER_BUS_2=%d", m.RedisClusterPorts[1]+clusterBusOff),
		fmt.Sprintf("OTS_E2E_CLUSTER_BUS_3=%d", m.RedisClusterPorts[2]+clusterBusOff),
	}, "\n") + "\n"
}

func prepareEphemeralDockerConfig(outDir string) error {
	srcPath := ""
	if cfgDir := strings.TrimSpace(os.Getenv("DOCKER_CONFIG")); cfgDir != "" {
		srcPath = filepath.Join(cfgDir, "config.json")
	} else if home, err := os.UserHomeDir(); err == nil && home != "" {
		srcPath = filepath.Join(home, ".docker", "config.json")
	}
	if srcPath == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Clean(srcPath)) //#nosec G304 G703 -- Reading user's existing Docker CLI config path
	if err == nil {
		sanitized, sanErr := sanitizeDockerConfigJSON(raw, func(name string) bool {
			_, lookErr := exec.LookPath(name)
			return lookErr == nil
		})
		if sanErr == nil {
			dstPath := filepath.Join(outDir, "docker-config", "config.json")
			if writeErr := os.WriteFile(dstPath, sanitized, fileModePrivate); writeErr != nil { //#nosec G306 -- Private ephemeral docker config
				return fmt.Errorf("writing ephemeral docker config: %w", writeErr)
			}
		}
	}
	return nil
}

func sanitizeDockerConfigJSON(raw []byte, hasBinary func(string) bool) ([]byte, error) {
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parsing docker config: %w", err)
	}
	if store, ok := cfg["credsStore"].(string); ok && store != "" {
		if !hasBinary(store) && !hasBinary("docker-credential-"+store) {
			delete(cfg, "credsStore")
		}
	}
	if helpers, ok := cfg["credHelpers"].(map[string]any); ok {
		for host, v := range helpers {
			helper, _ := v.(string)
			if helper != "" && !hasBinary(helper) && !hasBinary("docker-credential-"+helper) {
				delete(helpers, host)
			}
		}
		if len(helpers) == 0 {
			delete(cfg, "credHelpers")
		}
	}
	out, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshaling sanitized docker config: %w", err)
	}
	return out, nil
}

// rfc3526DH2048PEM encodes the standard IETF RFC 3526 Group 14 2048-bit MODP safe prime
// as PKCS#3 DH PARAMETERS so OpenLDAP starts TLS immediately without slow ephemeral generation.
func rfc3526DH2048PEM() []byte {
	const (
		hexBase     = 16
		dhGenBase   = 2
		modp2048Hex = "" +
			"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
			"29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
			"EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
			"E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
			"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D" +
			"C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
			"83655D23DCA3AD961C62F356208552BB9ED529077096966D" +
			"670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
			"E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9" +
			"DE2BCBF6955817183995497CEA956AE515D2261898FA0510" +
			"15728E5A8AACAA68FFFFFFFFFFFFFFFF"
	)
	p, _ := new(big.Int).SetString(modp2048Hex, hexBase)
	der, _ := asn1.Marshal(struct {
		Prime *big.Int
		Base  *big.Int
	}{Prime: p, Base: big.NewInt(dhGenBase)})
	return pem.EncodeToMemory(&pem.Block{Type: "DH PARAMETERS", Bytes: der})
}
