package client

import (
	"bytes"
	"encoding/binary"
	"strings"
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

func TestOTSM2MessageTruncationFormatsAndDecodeErrors(t *testing.T) {
	// 250-rune multi-byte UTF-8 message truncates to 200 runes and unknown format normalizes to "text"
	longMsg := strings.Repeat("🔒", 250)
	for _, tc := range []struct {
		inFmt   string
		wantFmt string
	}{
		{inFmt: "text", wantFmt: "text"},
		{inFmt: "html", wantFmt: "html"},
		{inFmt: "json", wantFmt: "json"},
		{inFmt: "unknown", wantFmt: "text"},
	} {
		orig := Secret{Secret: "body", Message: longMsg, MessageFormat: tc.inFmt}
		raw, err := orig.serialize("")
		require.NoError(t, err)
		var decoded Secret
		require.NoError(t, decoded.read(raw, ""))
		assert.Equal(t, tc.wantFmt, decoded.MessageFormat)
		assert.Len(t, []rune(decoded.Message), maxSenderMessageRunes)
	}

	// Corrupted/truncated OTSM2 frames return errInvalidOTSM2Frame
	var s Secret
	require.ErrorIs(t, s.decodeBinaryV2([]byte("OTSM2\x02short")), errInvalidOTSM2Frame)

	badFmt := append(bytes.Clone(metaMarkerV2), 9, 0, 0, 0, 0, 0, 0, 0, 0)
	require.ErrorIs(t, s.decodeBinaryV2(badFmt), errInvalidOTSM2Frame)

	truncMsg := append(bytes.Clone(metaMarkerV2), 0, 0, 10, 'a', 'b', 'c', 0, 0, 0)
	require.Error(t, s.decodeBinaryV2(truncMsg))

	missingFiles := make([]byte, len(metaMarkerV2)+1+2+4+1)
	copy(missingFiles, metaMarkerV2)
	binary.BigEndian.PutUint16(missingFiles[len(metaMarkerV2)+1:], 0)
	binary.BigEndian.PutUint32(missingFiles[len(metaMarkerV2)+3:], 0)
	require.ErrorIs(t, s.decodeBinaryV2(missingFiles[:len(missingFiles)-1]), errInvalidOTSM2Frame)
}
