package client

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"slices"
)

const (
	maxSenderMessageRunes = 200
	otsm2VersionByte      = 0x02
	uint16LenBytes        = 2
	uint32LenBytes        = 4
)

type (
	// Secret represents a secret parsed from or prepared for binary serialization to the OTS API.
	Secret struct {
		Message       string
		MessageFormat string
		Secret        string //#nosec:G117 // This application works with secrets
		Attachments   []SecretAttachment
		Version       float64
	}

	// SecretAttachment represents a file attached to a Secret using zero-copy raw Content bytes.
	SecretAttachment struct {
		Name    string
		Type    string
		Content []byte
	}
)

var (
	metaMarkerV2 = []byte{'O', 'T', 'S', 'M', '2', otsm2VersionByte}

	formatToCode = map[string]byte{
		"text": 0,
		"md":   1,
		"html": 2,
		"json": 3,
	}
	codeToFormat = []string{"text", "md", "html", "json"}

	errInvalidOTSM2Frame = errors.New("invalid OTSM2 binary frame")
)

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

func (o *Secret) decodeBinaryV2(data []byte) error {
	if len(data) < len(metaMarkerV2)+1+uint16LenBytes+uint32LenBytes+uint16LenBytes {
		return fmt.Errorf("%w: truncated header", errInvalidOTSM2Frame)
	}

	pos := len(metaMarkerV2)
	fmtCode := int(data[pos])
	pos++
	if fmtCode >= len(codeToFormat) {
		return fmt.Errorf("%w: unknown format code %d", errInvalidOTSM2Frame, fmtCode)
	}

	msgBytes, next, err := readUint16Prefixed(data, pos)
	if err != nil {
		return fmt.Errorf("reading sender message: %w", err)
	}
	pos = next

	secBytes, next, err := readUint32Prefixed(data, pos)
	if err != nil {
		return fmt.Errorf("reading secret body: %w", err)
	}
	pos = next

	if pos+uint16LenBytes > len(data) {
		return fmt.Errorf("%w: missing file count", errInvalidOTSM2Frame)
	}
	fileCount := int(binary.BigEndian.Uint16(data[pos : pos+uint16LenBytes]))
	pos += uint16LenBytes

	attachments := make([]SecretAttachment, 0, fileCount)
	for i := range fileCount {
		var nameBytes, typeBytes, contentBytes []byte
		nameBytes, pos, err = readUint16Prefixed(data, pos)
		if err != nil {
			return fmt.Errorf("reading attachment %d name: %w", i, err)
		}
		typeBytes, pos, err = readUint16Prefixed(data, pos)
		if err != nil {
			return fmt.Errorf("reading attachment %d type: %w", i, err)
		}
		contentBytes, pos, err = readUint32Prefixed(data, pos)
		if err != nil {
			return fmt.Errorf("reading attachment %d content: %w", i, err)
		}
		attachments = append(attachments, SecretAttachment{
			Name:    string(nameBytes),
			Type:    string(typeBytes),
			Content: bytes.Clone(contentBytes),
		})
	}

	if pos != len(data) {
		return fmt.Errorf("%w: unexpected trailing bytes (%d)", errInvalidOTSM2Frame, len(data)-pos)
	}

	o.Message = truncateMessage(string(msgBytes))
	if o.Message != "" {
		o.MessageFormat = codeToFormat[fmtCode]
	} else {
		o.MessageFormat = ""
	}
	o.Secret = string(secBytes)
	o.Attachments = attachments
	o.Version = 2.0
	return nil
}

func (o Secret) encodeBinaryV2() ([]byte, error) {
	msg := truncateMessage(o.Message)
	fmtStr := normalizeMessageFormat(o.MessageFormat)
	if msg != "" && fmtStr == "" {
		fmtStr = "text"
	}
	fmtCode := formatToCode[fmtStr]

	if len(msg) > math.MaxUint16 {
		return nil, fmt.Errorf("%w: sender message too large", errInvalidOTSM2Frame)
	}
	if len(o.Attachments) > math.MaxUint16 {
		return nil, fmt.Errorf("%w: too many attachments", errInvalidOTSM2Frame)
	}

	if len(o.Secret) > math.MaxUint32 {
		return nil, fmt.Errorf("%w: secret payload exceeds uint32", errInvalidOTSM2Frame)
	}
	totalSize := len(metaMarkerV2) + 1 + uint16LenBytes + len(msg) + uint32LenBytes + len(o.Secret) + uint16LenBytes
	for _, att := range o.Attachments {
		if len(att.Name) > math.MaxUint16 || len(att.Type) > math.MaxUint16 {
			return nil, fmt.Errorf("%w: attachment metadata exceeds uint16", errInvalidOTSM2Frame)
		}
		if len(att.Content) > math.MaxUint32 {
			return nil, fmt.Errorf("%w: attachment content exceeds uint32", errInvalidOTSM2Frame)
		}
		totalSize += uint16LenBytes + len(att.Name) + uint16LenBytes + len(att.Type) + uint32LenBytes + len(att.Content)
	}

	buf := make([]byte, 0, totalSize)
	buf = append(buf, metaMarkerV2...)
	buf = append(buf, fmtCode)
	buf = appendUint16String(buf, msg)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(o.Secret))) //#nosec G115 -- Validated <= math.MaxUint32 above
	buf = append(buf, o.Secret...)
	buf = binary.BigEndian.AppendUint16(buf, uint16(min(len(o.Attachments), math.MaxUint16)))

	for _, att := range o.Attachments {
		buf = appendUint16String(buf, att.Name)
		buf = appendUint16String(buf, att.Type)
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(att.Content))) //#nosec G115 -- Validated <= math.MaxUint32 above
		buf = append(buf, att.Content...)
	}

	return buf, nil
}

func (o *Secret) read(data []byte, passphrase string) (err error) {
	if passphrase != "" {
		if data, err = Decrypt(passphrase, data); err != nil {
			return fmt.Errorf("decrypting data: %w", err)
		}
	}

	if !bytes.HasPrefix(data, metaMarkerV2) {
		// Simple secret fast path
		o.Secret = string(data)
		return nil
	}

	return o.decodeBinaryV2(data)
}

func (o Secret) serialize(passphrase string) ([]byte, error) {
	var data []byte

	if len(o.Attachments) == 0 && o.Message == "" && !bytes.HasPrefix([]byte(o.Secret), metaMarkerV2) {
		data = []byte(o.Secret)
	} else {
		var err error
		data, err = o.encodeBinaryV2()
		if err != nil {
			return nil, err
		}
	}

	if passphrase == "" {
		return data, nil
	}

	out, err := Encrypt(passphrase, data)
	if err != nil {
		return nil, fmt.Errorf("encrypting secret payload: %w", err)
	}
	return out, nil
}

func appendUint16String(buf []byte, s string) []byte {
	n := uint16(min(len(s), math.MaxUint16))
	buf = binary.BigEndian.AppendUint16(buf, n)
	return append(buf, s[:n]...)
}

func readUint16Prefixed(data []byte, pos int) (val []byte, next int, err error) {
	if pos+uint16LenBytes > len(data) {
		return nil, 0, fmt.Errorf("%w: truncated uint16 length", errInvalidOTSM2Frame)
	}
	l := int(binary.BigEndian.Uint16(data[pos : pos+uint16LenBytes]))
	pos += uint16LenBytes
	if l < 0 || pos+l > len(data) {
		return nil, 0, fmt.Errorf("%w: out-of-bounds uint16 slice", errInvalidOTSM2Frame)
	}
	return data[pos : pos+l], pos + l, nil
}

func readUint32Prefixed(data []byte, pos int) (val []byte, next int, err error) {
	if pos+uint32LenBytes > len(data) {
		return nil, 0, fmt.Errorf("%w: truncated uint32 length", errInvalidOTSM2Frame)
	}
	l := int(binary.BigEndian.Uint32(data[pos : pos+uint32LenBytes]))
	pos += uint32LenBytes
	if l < 0 || pos+l > len(data) {
		return nil, 0, fmt.Errorf("%w: out-of-bounds uint32 slice", errInvalidOTSM2Frame)
	}
	return data[pos : pos+l], pos + l, nil
}
