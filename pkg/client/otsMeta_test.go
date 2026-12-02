package client

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadWriteBinaryOTSMeta(t *testing.T) {
	pass := "IKeiXsyGuVWdMUG8Fj3R" //#nosec:G101 // Test dummy key
	orig := Secret{
		Secret:        "I'm a secret!",
		Message:       "Deliver safely",
		MessageFormat: "md",
		Attachments: []SecretAttachment{{
			Name:    "secret.txt",
			Type:    "text/plain",
			Content: []byte("I'm a very secret file.\n"),
		}},
	}

	raw, err := orig.serialize(pass)
	require.NoError(t, err)
	assert.True(t, bytes.HasPrefix(raw, []byte("OTSGCM2")))

	var parsed Secret
	require.NoError(t, parsed.read(raw, pass))
	assert.Equal(t, Secret{
		Secret:        "I'm a secret!",
		Message:       "Deliver safely",
		MessageFormat: "md",
		Version:       2.0,
		Attachments: []SecretAttachment{{
			Name:    "secret.txt",
			Type:    "text/plain",
			Content: []byte("I'm a very secret file.\n"),
		}},
	}, parsed)
}

func TestReadWriteSimpleSecretAndPrefixEscape(t *testing.T) {
	pass := "YQHdft6hDnp575olczeq" //#nosec:G101 // Test dummy key
	orig := Secret{Secret: "I'm a secret!"}

	raw, err := orig.serialize(pass)
	require.NoError(t, err)
	var s Secret
	require.NoError(t, s.read(raw, pass))
	assert.Equal(t, orig, s)

	// Plain secret starting with OTSM2 marker must round-trip losslessly
	prefixed := Secret{Secret: "OTSM2\x02looks-like-header"} //#nosec:G101 // Test dummy payload
	unenc, err := prefixed.serialize("")
	require.NoError(t, err)
	assert.True(t, bytes.HasPrefix(unenc, metaMarkerV2))

	var s2 Secret
	require.NoError(t, s2.read(unenc, ""))
	assert.Equal(t, prefixed.Secret, s2.Secret)
}

func TestSerializeOTSMetaUnencryptedFrame(t *testing.T) {
	data, err := Secret{
		Secret: "I'm a secret!",
		Attachments: []SecretAttachment{{
			Name:    "secret.txt",
			Type:    "text/plain",
			Content: []byte("I'm a very secret file.\n"),
		}},
	}.serialize("")
	require.NoError(t, err)
	assert.True(t, bytes.HasPrefix(data, metaMarkerV2))
	// Confirm raw attachment bytes are stored without Base64 encoding
	assert.True(t, bytes.Contains(data, []byte("I'm a very secret file.\n")))
}
