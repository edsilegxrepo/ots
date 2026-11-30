package client

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
)

const maxSenderMessageRunes = 200

type (
	// Secret represents a secret parsed from / prepared for
	// serialization to the OTS API
	Secret struct {
		Message       string             `json:"message,omitempty"`
		MessageFormat string             `json:"messageFormat,omitempty"`
		Secret        string             `json:"secret"` //#nosec:G117 // This application works with secrets
		Attachments   []SecretAttachment `json:"attachments,omitempty"`
		Version       float64            `json:"v,omitempty"`
	}

	// SecretAttachment represents a file attached to a Secret. The Data
	// property must be the plain content (binary / text / ...) of the
	// file to attach. The base64 en-/decoding is done transparently.
	// The Name is the name of the file shown to the user (so ideally
	// should be the file-name on the source system). The Type should
	// contain the mime time of the file or an empty string.
	SecretAttachment struct {
		Name    string `json:"name"`
		Type    string `json:"type"`
		Data    string `json:"data"`
		Content []byte `json:"-"`
	}
)

var metaMarker = []byte("OTSMeta")

func normalizeMessageFormat(format string) string {
	if format == "" {
		return ""
	}
	if slices.Contains([]string{"text", "md", "html", "json"}, format) {
		return format
	}
	return "text"
}

func truncateMessage(msg string) string {
	runes := []rune(msg)
	if len(runes) <= maxSenderMessageRunes {
		return msg
	}
	return string(runes[:maxSenderMessageRunes])
}

func (o *Secret) read(data []byte, passphrase string) (err error) {
	if passphrase != "" {
		if data, err = Decrypt(passphrase, data); err != nil {
			return fmt.Errorf("decrypting data: %w", err)
		}
	}

	if !bytes.HasPrefix(data, metaMarker) {
		// We have a simple secret, makes less effort for us
		o.Secret = string(data)
		return nil
	}

	if err = json.Unmarshal(data[len(metaMarker):], o); err != nil {
		return fmt.Errorf("decoding JSON payload: %w", err)
	}

	o.Message = truncateMessage(o.Message)
	o.MessageFormat = normalizeMessageFormat(o.MessageFormat)

	for i := range o.Attachments {
		o.Attachments[i].Content, err = decodeBase64Flexible(o.Attachments[i].Data)
		if err != nil {
			return fmt.Errorf("decoding attachment %d: %w", i, err)
		}
	}

	return nil
}

func (o Secret) serialize(passphrase string) ([]byte, error) {
	var data []byte

	if len(o.Attachments) == 0 && o.Message == "" {
		// No attachments or sender message? Keep classic plain-secret format.
		data = []byte(o.Secret)
	} else {
		payloadObj := o
		payloadObj.Message = truncateMessage(o.Message)
		payloadObj.MessageFormat = normalizeMessageFormat(o.MessageFormat)
		if payloadObj.Message != "" && payloadObj.MessageFormat == "" {
			payloadObj.MessageFormat = "text"
		}
		payloadObj.Attachments = make([]SecretAttachment, len(o.Attachments))
		for i, att := range o.Attachments {
			att.Data = base64.StdEncoding.EncodeToString(att.Content)
			payloadObj.Attachments[i] = att
		}

		j, err := json.Marshal(payloadObj) //#nosec:G117 // This application works with secrets
		if err != nil {
			return nil, fmt.Errorf("encoding JSON payload: %w", err)
		}

		data = append(metaMarker, j...) //nolint:gocritic // :shrug:
	}

	if passphrase == "" {
		// No encryption requested
		return data, nil
	}

	out, err := Encrypt(passphrase, data)
	if err != nil {
		return nil, fmt.Errorf("encrypting data: %w", err)
	}
	return out, nil
}
