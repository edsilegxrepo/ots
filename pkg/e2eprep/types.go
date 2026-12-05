// Package e2eprep generates ephemeral TLS materials, SecretProtector keys/ciphertexts,
// and service configurations for WSL2 container_e2e runs without host CLI dependencies.
package e2eprep

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"math/big"
	"net"
	"strconv"
	"strings"
)

const (
	argon2KeyLen       = 32
	argon2MemKiB       = 65536
	argon2SaltLen      = 16
	argon2Threads      = 2
	argon2Time         = 1
	certValidHours     = 24
	clusterBusOff      = 10000
	dirModePrivate     = 0o700
	dirModePublic      = 0o755
	fileModeKey        = 0o400
	fileModePrivate    = 0o600
	fileModePublic     = 0o644
	masterKeyBytes     = 32
	minClusterBasePort = 30000
	maxClusterBasePort = 55000
	maxPortProbeTries  = 32
	portLDAP           = 389
	portLDAPS          = 636
	portMailpitHTTP    = 8025
	portMailpitSMTP    = 1025
	portMemcached      = 11211
	portRedis          = 6379
	secretRawBytes     = 24
)

type (
	// Options controls ephemeral artifact generation for container_e2e runs.
	Options struct {
		BindHost string
	}

	// Manifest describes every ephemeral secret, key, cert, and fixed port binding created for a run.
	Manifest struct {
		Dir                       string `json:"dir"`
		CAFile                    string `json:"caFile"`
		ServerCertFile            string `json:"serverCertFile"`
		ServerKeyFile             string `json:"serverKeyFile"`
		MasterKeyFile             string `json:"masterKeyFile"`
		LDAPBindDN                string `json:"ldapBindDn"`
		LDAPBaseDN                string `json:"ldapBaseDn"`
		LDAPUserPassword          string `json:"ldapUserPassword"`
		LDAPBindPasswordPlain     string `json:"ldapBindPasswordPlain"`
		LDAPBindPasswordEnc       string `json:"ldapBindPasswordEnc"`
		RedisPasswordPlain        string `json:"redisPasswordPlain"`
		RedisPasswordEnc          string `json:"redisPasswordEnc"`
		OIDCUserPassword          string `json:"oidcUserPassword"`
		FwdUserPassword           string `json:"fwdUserPassword"`
		OIDCClientID              string `json:"oidcClientId"`
		OIDCClientSecretPlain     string `json:"oidcClientSecretPlain"`
		OIDCClientSecretEnc       string `json:"oidcClientSecretEnc"`
		SMTPUser                  string `json:"smtpUser"`
		SMTPPasswordPlain         string `json:"smtpPasswordPlain"`
		SMTPPasswordEnc           string `json:"smtpPasswordEnc"`
		NotifySigningSecretPlain  string `json:"notifySigningSecretPlain"`
		NotifySigningSecretEnc    string `json:"notifySigningSecretEnc"`
		ReceiptSigningSecretPlain string `json:"receiptSigningSecretPlain"`
		ReceiptSigningSecretEnc   string `json:"receiptSigningSecretEnc"`
		AutheliaPort              int    `json:"autheliaPort"`
		OTSCallbackPort           int    `json:"otsCallbackPort"`
		RedisMasterPort           int    `json:"redisMasterPort"`
		RedisReplicaPort          int    `json:"redisReplicaPort"`
		RedisSentinelPort         int    `json:"redisSentinelPort"`
		RedisClusterPorts         [3]int `json:"redisClusterPorts"`
		AutheliaBaseURL           string `json:"autheliaBaseUrl"`
		OTSCallbackURL            string `json:"otsCallbackUrl"`
		OTSE2EEnvFile             string `json:"otsE2eEnvFile"`
	}

	// Endpoints captures dynamic 127.0.0.1 host:port addresses verified live by WaitReady.
	Endpoints struct {
		RedisStandaloneAddr string   `json:"redisStandaloneAddr"`
		RedisMasterAddr     string   `json:"redisMasterAddr"`
		RedisReplicaAddr    string   `json:"redisReplicaAddr"`
		RedisSentinelAddr   string   `json:"redisSentinelAddr"`
		RedisClusterAddrs   []string `json:"redisClusterAddrs"`
		MemcachedAddrs      []string `json:"memcachedAddrs"`
		LDAPPrimaryLDAPS    string   `json:"ldapPrimaryLdaps"`
		LDAPPrimaryStartTLS string   `json:"ldapPrimaryStartTls"`
		LDAPSecondLDAPS     string   `json:"ldapSecondLdaps"`
		LDAPSecondStartTLS  string   `json:"ldapSecondStartTls"`
		AutheliaURL         string   `json:"autheliaUrl"`
		MailpitSMTPAddr     string   `json:"mailpitSmtpAddr"`
		MailpitHTTPURL      string   `json:"mailpitHttpUrl"`
	}
)

func pickFreePort(ctx context.Context, used map[int]struct{}) (int, error) {
	for range maxPortProbeTries {
		ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			return 0, fmt.Errorf("allocating ephemeral loopback port: %w", err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
		if used != nil {
			if _, exists := used[port]; exists {
				continue
			}
			used[port] = struct{}{}
		}
		return port, nil
	}
	return 0, fmt.Errorf("unable to reserve unique ephemeral loopback port")
}

func pickClusterPortPair(ctx context.Context, used map[int]struct{}) (int, error) {
	for range maxPortProbeTries {
		port, err := pickFreePort(ctx, nil)
		if err != nil {
			return 0, fmt.Errorf("allocating cluster data port: %w", err)
		}
		if port > maxClusterBasePort {
			nBig, rErr := rand.Int(rand.Reader, big.NewInt(maxClusterBasePort-minClusterBasePort))
			if rErr != nil {
				continue
			}
			port = minClusterBasePort + int(nBig.Int64())
			dataLn, dataErr := (&net.ListenConfig{}).Listen(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
			if dataErr != nil {
				continue
			}
			_ = dataLn.Close()
		}
		busPort := port + clusterBusOff
		if used != nil {
			if _, exists := used[port]; exists {
				continue
			}
			if _, busExists := used[busPort]; busExists {
				continue
			}
		}
		busLn, busErr := (&net.ListenConfig{}).Listen(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(busPort)))
		if busErr == nil {
			_ = busLn.Close()
			if used != nil {
				used[port] = struct{}{}
				used[busPort] = struct{}{}
			}
			return port, nil
		}
	}
	return 0, fmt.Errorf("unable to reserve free cluster port+bus pair")
}

func randomSecret(prefix string) (string, error) {
	buf := make([]byte, secretRawBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("reading random secret bytes: %w", err)
	}
	return prefix + strings.NewReplacer("+", "A", "/", "B", "=", "").Replace(base64.StdEncoding.EncodeToString(buf)), nil
}
