package notify

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	htmltpl "html/template"
	"net"
	"net/mail"
	"net/smtp"
	"net/url"
	"strconv"
	"strings"
	// nosemgrep: go.lang.security.audit.xss.import-text-template.import-text-template
	texttpl "text/template"
	"time"
)

const (
	defaultSMTPPort         = 587
	defaultSMTPTimeout      = 15 * time.Second
	maxSecretIDLength       = 128
	mimeBoundaryRandomBytes = 12
)

type (
	// SMTPConfig configures outbound Dual-Channel emails and Read Receipts.
	SMTPConfig struct {
		Enabled                 bool
		Host                    string
		Port                    int
		Username                string
		Password                string //#nosec:G117 // SMTP credential
		From                    string
		ExternalBaseURL         string
		AllowedRecipientDomains []string
		AllowUnauthenticated    bool
		AllowOpenRecipients     bool
		RequireTLS              bool
		ImplicitTLS             bool
		AllowInsecureTLS        bool
	}

	// SMTPTestResult summarizes an administrative or startup SMTP relay connectivity probe.
	SMTPTestResult struct {
		Host          string `json:"host"`
		Port          int    `json:"port"`
		TLSMode       string `json:"tls_mode"`
		Authenticated bool   `json:"authenticated"`
		TestEmailSent bool   `json:"test_email_sent"`
	}

	// DualChannelEmailRequest captures the strictly key-free parameters for sending Channel 1 (#secret_id only).
	DualChannelEmailRequest struct {
		RecipientEmail string
		SecretID       string
		SenderName     string
		SenderEmail    string
		RequestBaseURL string
		ExpiresAt      *time.Time
	}

	// ReadReceiptEmailRequest notifies an authenticated creator that their secret was revealed or burned.
	ReadReceiptEmailRequest struct {
		RecipientEmail string
		SecretIDPrefix string
		Status         string
		ReadsRemaining int
		OccurredAt     time.Time
	}

	// SMTPMailer renders fixed templates and sends Dual-Channel emails via TLS-enforced or NO-AUTH subnet-relay SMTP.
	SMTPMailer struct {
		cfg            SMTPConfig
		fromAddr       string
		allowedDomains map[string]bool
		sendFunc       func(ctx context.Context, addr string, auth smtp.Auth, from string, to []string, msg []byte) error
		testConnFunc   func(ctx context.Context) (string, error)
	}
)

var (
	// ErrInvalidRecipient indicates malformed or disallowed recipient email addresses.
	ErrInvalidRecipient = errors.New("invalid or disallowed recipient email address")
	// ErrInvalidSecretID indicates a malformed secret ID or forbidden decryption key fragment in notification input.
	ErrInvalidSecretID = errors.New("invalid secret ID: notification requests must not include decryption keys or URL fragments")
	// ErrInvalidBaseURL indicates the instance origin or configured externalBaseUrl is missing, insecure, or malformed.
	ErrInvalidBaseURL = errors.New("invalid or insecure short-link base URL")

	dualChannelTextTpl = texttpl.Must(texttpl.New("dual_text").Parse(
		`Hello,

{{.SenderDisplay}} shared a one-time secret with you via OTS.

Channel 1 — Secret Link (no decryption key included):
{{.ShortLink}}

Channel 2 — Decryption Key:
Obtain the decryption key separately from the sender before opening the link above.
{{if .ExpiryText}}
Expiration: {{.ExpiryText}}
{{end}}
`))

	dualChannelHTMLTpl = htmltpl.Must(htmltpl.New("dual_html").Parse(
		`<!DOCTYPE html>
<html>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; color: #1f2937;">
  <h2 style="margin-bottom: 8px;">One-Time Secret Shared With You</h2>
  <p><strong>{{.SenderDisplay}}</strong> shared a zero-knowledge one-time secret via OTS.</p>
  <p><strong>Channel 1 (Short Link Only):</strong><br>
  <a href="{{.ShortLink}}">{{.ShortLink}}</a></p>
  <p style="background: #f3f4f6; padding: 10px 12px; border-radius: 6px;">
    <strong>Channel 2:</strong> Enter the separate decryption key provided independently by the sender.
  </p>
  {{if .ExpiryText}}<p style="color: #6b7280; font-size: 13px;">Expires: {{.ExpiryText}}</p>{{end}}
</body>
</html>`))

	receiptTextTpl = texttpl.Must(texttpl.New("receipt_text").Parse(
		`Hello,

Your one-time secret ({{.SecretIDPrefix}}) status changed to: {{.Status}}.
Timestamp (UTC): {{.Timestamp}}
Remaining reads: {{.ReadsRemaining}}
`))

	receiptHTMLTpl = htmltpl.Must(htmltpl.New("receipt_html").Parse(
		`<!DOCTYPE html>
<html>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; color: #1f2937;">
  <h2 style="margin-bottom: 8px;">OTS Read Receipt Notice</h2>
  <p>Secret <code>{{.SecretIDPrefix}}</code> transitioned to <strong>{{.Status}}</strong>.</p>
  <p style="color: #6b7280; font-size: 13px;">Time (UTC): {{.Timestamp}} | Remaining reads: {{.ReadsRemaining}}</p>
</body>
</html>`))

	diagnosticTextTpl = texttpl.Must(texttpl.New("diag_text").Parse(
		`OTS SMTP Relay Diagnostic Test

Host: {{.Host}}:{{.Port}}
TLS Mode: {{.TLSMode}}
Timestamp (UTC): {{.Timestamp}}
`))

	diagnosticHTMLTpl = htmltpl.Must(htmltpl.New("diag_html").Parse(
		`<!DOCTYPE html>
<html>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; color: #1f2937;">
  <h2 style="margin-bottom: 8px;">OTS SMTP Relay Diagnostic Test</h2>
  <p>Outbound SMTP connectivity from OTS succeeded.</p>
  <p style="color: #6b7280; font-size: 13px;">Relay: <code>{{.Host}}:{{.Port}}</code> | TLS Mode: <strong>{{.TLSMode}}</strong> | Time (UTC): {{.Timestamp}}</p>
</body>
</html>`))
)

// NewSMTPMailer validates SMTP configuration and initializes a TLS-enforced outbound mailer.
func NewSMTPMailer(cfg SMTPConfig) (*SMTPMailer, error) {
	if !cfg.Enabled {
		return nil, nil //nolint:nilnil // Disabled SMTP configuration returns nil mailer cleanly
	}
	host := strings.TrimSpace(cfg.Host)
	if host == "" {
		return nil, errors.New("smtp host is required when smtp.enabled is true")
	}
	port := cfg.Port
	if port <= 0 {
		port = defaultSMTPPort
	}
	fromParsed, err := parseCleanEmail(cfg.From)
	if err != nil {
		return nil, fmt.Errorf("invalid smtp.from address: %w", err)
	}
	if ext := strings.TrimSpace(cfg.ExternalBaseURL); ext != "" {
		if _, err := validateBaseURL(ext); err != nil {
			return nil, fmt.Errorf("invalid smtp.externalBaseUrl: %w", err)
		}
	}

	domains := make(map[string]bool, len(cfg.AllowedRecipientDomains))
	for _, d := range cfg.AllowedRecipientDomains {
		clean := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(d)), "@")
		if clean != "" {
			domains[clean] = true
		}
	}
	if cfg.AllowUnauthenticated && len(domains) == 0 && !cfg.AllowOpenRecipients {
		return nil, errors.New("unauthenticated SMTP requires allowedRecipientDomains (or explicit allowOpenRecipients: true)")
	}
	cfg.Host = host
	cfg.Port = port
	m := &SMTPMailer{
		cfg:            cfg,
		fromAddr:       fromParsed.Address,
		allowedDomains: domains,
	}
	m.sendFunc = m.sendMailSMTP
	return m, nil
}

// SendDualChannelEmail sends strictly the key-free Channel 1 link (<base>#<secret_id>) to an allowlisted recipient.
func (m *SMTPMailer) SendDualChannelEmail(ctx context.Context, req DualChannelEmailRequest) error {
	if m == nil {
		return errors.New("smtp mailer is not configured")
	}
	if err := validateChannelOneSecretID(req.SecretID); err != nil {
		return err
	}
	toAddr, err := m.validateRecipient(req.RecipientEmail)
	if err != nil {
		return err
	}

	baseURL := strings.TrimSpace(m.cfg.ExternalBaseURL)
	if baseURL == "" {
		baseURL = strings.TrimSpace(req.RequestBaseURL)
	}
	cleanBase, err := validateBaseURL(baseURL)
	if err != nil {
		return fmt.Errorf("resolving short-link base URL: %w", err)
	}
	shortLink := cleanBase + "/#" + url.PathEscape(strings.TrimSpace(req.SecretID))

	senderDisplay := formatSenderDisplay(req.SenderName, req.SenderEmail)
	expiryText := ""
	if req.ExpiresAt != nil && !req.ExpiresAt.IsZero() {
		expiryText = req.ExpiresAt.UTC().Format(time.RFC1123)
	}

	data := struct {
		SenderDisplay string
		ShortLink     string
		ExpiryText    string
	}{
		SenderDisplay: senderDisplay,
		ShortLink:     shortLink,
		ExpiryText:    expiryText,
	}

	return m.renderAndSend(ctx, toAddr, "Zero-Knowledge One-Time Secret Shared", dualChannelTextTpl, dualChannelHTMLTpl, data)
}

// SendReadReceiptEmail delivers a Read Receipt alert to the secret creator's verified email address.
func (m *SMTPMailer) SendReadReceiptEmail(ctx context.Context, req ReadReceiptEmailRequest) error {
	if m == nil {
		return errors.New("smtp mailer is not configured")
	}
	toAddr, err := parseCleanEmail(req.RecipientEmail)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidRecipient, err)
	}
	ts := req.OccurredAt.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	prefix := strings.TrimSpace(req.SecretIDPrefix)
	if prefix == "" {
		prefix = "secret"
	}
	data := struct {
		SecretIDPrefix string
		Status         string
		Timestamp      string
		ReadsRemaining int
	}{
		SecretIDPrefix: prefix,
		Status:         strings.TrimSpace(req.Status),
		Timestamp:      ts.Format(time.RFC3339),
		ReadsRemaining: req.ReadsRemaining,
	}
	return m.renderAndSend(ctx, toAddr.Address, "OTS Read Receipt: "+data.Status, receiptTextTpl, receiptHTMLTpl, data)
}

// SetTestConnectionFunc overrides SMTP handshake verification for deterministic unit and E2E testing.
func (m *SMTPMailer) SetTestConnectionFunc(fn func(ctx context.Context) (string, error)) {
	if m != nil && fn != nil {
		m.testConnFunc = fn
	}
}

// SetTestSendFunc overrides SMTP network transport for deterministic unit and E2E testing.
func (m *SMTPMailer) SetTestSendFunc(fn func(addr string, auth smtp.Auth, from string, to []string, msg []byte) error) {
	if m != nil && fn != nil {
		m.sendFunc = func(_ context.Context, addr string, auth smtp.Auth, from string, to []string, msg []byte) error {
			return fn(addr, auth, from, to, msg)
		}
	}
}

// TestConnection verifies SMTP relay connectivity (Dial -> EHLO -> TLS/STARTTLS -> optional AUTH -> NOOP -> QUIT)
// and, when optionalRecipient is provided, validates allowedRecipientDomains and sends a harmless diagnostic test email.
func (m *SMTPMailer) TestConnection(ctx context.Context, optionalRecipient string) (SMTPTestResult, error) {
	if m == nil {
		return SMTPTestResult{}, errors.New("smtp mailer is not configured")
	}
	var toAddr string
	if strings.TrimSpace(optionalRecipient) != "" {
		validated, err := m.validateRecipient(optionalRecipient)
		if err != nil {
			return SMTPTestResult{}, err
		}
		toAddr = validated
	}

	tlsMode, err := m.probeHandshake(ctx)
	if err != nil {
		return SMTPTestResult{}, err
	}

	res := SMTPTestResult{
		Host:          m.cfg.Host,
		Port:          m.cfg.Port,
		TLSMode:       tlsMode,
		Authenticated: m.cfg.Username != "",
	}
	if toAddr != "" {
		diagData := struct {
			Host      string
			Port      int
			TLSMode   string
			Timestamp string
		}{
			Host:      m.cfg.Host,
			Port:      m.cfg.Port,
			TLSMode:   tlsMode,
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		}
		if sendErr := m.renderAndSend(ctx, toAddr, "OTS SMTP Relay Diagnostic Test", diagnosticTextTpl, diagnosticHTMLTpl, diagData); sendErr != nil {
			return res, sendErr
		}
		res.TestEmailSent = true
	}
	return res, nil
}

func (m *SMTPMailer) buildSMTPAuth() smtp.Auth {
	if m.cfg.Username == "" {
		return nil
	}
	return smtp.PlainAuth("", m.cfg.Username, m.cfg.Password, m.cfg.Host)
}

func (m *SMTPMailer) buildTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         m.cfg.Host,
		InsecureSkipVerify: m.cfg.AllowInsecureTLS, //#nosec:G402 // Explicit operator opt-in for lab/self-signed relays
	}
}

func (m *SMTPMailer) dialSMTPClient(ctx context.Context, addr string, deadline time.Time) (*smtp.Client, string, error) {
	dialer := net.Dialer{Timeout: defaultSMTPTimeout}
	tlsCfg := m.buildTLSConfig()
	dialCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	var (
		conn net.Conn
		err  error
	)
	if m.cfg.ImplicitTLS {
		tlsDialer := tls.Dialer{NetDialer: &dialer, Config: tlsCfg}
		conn, err = tlsDialer.DialContext(dialCtx, "tcp", addr)
	} else {
		conn, err = dialer.DialContext(dialCtx, "tcp", addr)
	}
	if err != nil {
		return nil, "", fmt.Errorf("dialing SMTP server %s: %w", addr, err)
	}
	if deadlineErr := conn.SetDeadline(deadline); deadlineErr != nil {
		_ = conn.Close()
		return nil, "", fmt.Errorf("setting SMTP connection deadline: %w", deadlineErr)
	}

	client, err := smtp.NewClient(conn, m.cfg.Host)
	if err != nil {
		_ = conn.Close()
		return nil, "", fmt.Errorf("creating SMTP client: %w", err)
	}
	if m.cfg.ImplicitTLS {
		return client, "implicit-tls", nil
	}

	if ok, _ := client.Extension("STARTTLS"); ok {
		if err := client.StartTLS(tlsCfg); err != nil {
			_ = client.Close()
			return nil, "", fmt.Errorf("smtp STARTTLS negotiation: %w", err)
		}
		return client, "starttls", nil
	}

	if m.cfg.Username != "" {
		_ = client.Close()
		return nil, "", errors.New("smtp server does not support required STARTTLS encryption when SMTP AUTH is configured")
	}
	if m.cfg.RequireTLS {
		_ = client.Close()
		return nil, "", errors.New("smtp server does not support required STARTTLS encryption")
	}
	return client, "plaintext", nil
}

func (m *SMTPMailer) probeHandshake(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("smtp probe cancelled: %w", err)
	}
	if m.testConnFunc != nil {
		return m.testConnFunc(ctx)
	}
	deadline := effectiveSMTPDeadline(ctx)
	addr := net.JoinHostPort(m.cfg.Host, strconv.Itoa(m.cfg.Port))
	client, tlsMode, err := m.dialSMTPClient(ctx, addr, deadline)
	if err != nil {
		return "", err
	}
	defer func() { _ = client.Close() }()

	if auth := m.buildSMTPAuth(); auth != nil {
		if err := client.Auth(auth); err != nil {
			return tlsMode, fmt.Errorf("smtp authentication: %w", err)
		}
	}
	if err := client.Noop(); err != nil {
		return tlsMode, fmt.Errorf("smtp NOOP probe: %w", err)
	}
	if err := client.Quit(); err != nil {
		return tlsMode, fmt.Errorf("smtp QUIT: %w", err)
	}
	return tlsMode, nil
}

func (m *SMTPMailer) renderAndSend(ctx context.Context, toAddr, subject string, textT *texttpl.Template, htmlT *htmltpl.Template, data any) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("email send cancelled: %w", err)
	}
	var textBuf, htmlBuf bytes.Buffer
	if err := textT.Execute(&textBuf, data); err != nil {
		return fmt.Errorf("rendering text email template: %w", err)
	}
	if err := htmlT.Execute(&htmlBuf, data); err != nil {
		return fmt.Errorf("rendering HTML email template: %w", err)
	}

	rawMIME := buildMultipartMIME(m.fromAddr, toAddr, sanitizeHeaderValue(subject), textBuf.String(), htmlBuf.String())
	addr := net.JoinHostPort(m.cfg.Host, strconv.Itoa(m.cfg.Port))
	if err := m.sendFunc(ctx, addr, m.buildSMTPAuth(), m.fromAddr, []string{toAddr}, rawMIME); err != nil {
		return fmt.Errorf("sending SMTP email: %w", err)
	}
	return nil
}

func (m *SMTPMailer) sendMailSMTP(ctx context.Context, addr string, auth smtp.Auth, from string, to []string, msg []byte) error {
	deadline := effectiveSMTPDeadline(ctx)
	client, _, err := m.dialSMTPClient(ctx, addr, deadline)
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()

	if auth != nil {
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("smtp authentication: %w", err)
		}
	}
	if err := client.Mail(from); err != nil {
		return fmt.Errorf("smtp MAIL FROM: %w", err)
	}
	for _, rcpt := range to {
		if err := client.Rcpt(rcpt); err != nil {
			return fmt.Errorf("smtp RCPT TO: %w", err)
		}
	}
	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("smtp DATA command: %w", err)
	}
	if _, err := w.Write(msg); err != nil {
		_ = w.Close()
		return fmt.Errorf("writing SMTP body: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("finalizing SMTP DATA: %w", err)
	}
	if err := client.Quit(); err != nil {
		return fmt.Errorf("smtp QUIT: %w", err)
	}
	return nil
}

func (m *SMTPMailer) validateRecipient(raw string) (string, error) {
	parsed, err := parseCleanEmail(raw)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidRecipient, err)
	}
	if len(m.allowedDomains) > 0 {
		_, domain, ok := strings.Cut(strings.ToLower(parsed.Address), "@")
		if !ok || !m.allowedDomains[domain] {
			return "", fmt.Errorf("%w: domain not in allowedRecipientDomains", ErrInvalidRecipient)
		}
	}
	return parsed.Address, nil
}

func buildMultipartMIME(from, to, subject, textBody, htmlBody string) []byte {
	boundary := newMIMEBoundary()
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "From: %s\r\n", from)
	fmt.Fprintf(&buf, "To: %s\r\n", to)
	fmt.Fprintf(&buf, "Subject: %s\r\n", subject)
	fmt.Fprintf(&buf, "Date: %s\r\n", time.Now().UTC().Format(time.RFC1123Z))
	_, _ = buf.WriteString("MIME-Version: 1.0\r\n")
	fmt.Fprintf(&buf, "Content-Type: multipart/alternative; boundary=%q\r\n", boundary)
	_, _ = buf.WriteString("\r\n")
	fmt.Fprintf(&buf, "--%s\r\n", boundary)
	_, _ = buf.WriteString("Content-Type: text/plain; charset=UTF-8\r\n\r\n")
	_, _ = buf.WriteString(strings.ReplaceAll(strings.TrimSpace(textBody), "\r\n", "\n"))
	_, _ = buf.WriteString("\r\n\r\n")
	fmt.Fprintf(&buf, "--%s\r\n", boundary)
	_, _ = buf.WriteString("Content-Type: text/html; charset=UTF-8\r\n\r\n")
	_, _ = buf.WriteString(strings.ReplaceAll(strings.TrimSpace(htmlBody), "\r\n", "\n"))
	_, _ = buf.WriteString("\r\n\r\n")
	fmt.Fprintf(&buf, "--%s--\r\n", boundary)
	return buf.Bytes()
}

func formatSenderDisplay(name, email string) string {
	cleanName := sanitizeHeaderValue(name)
	cleanEmail := sanitizeHeaderValue(email)
	switch {
	case cleanName != "" && cleanEmail != "":
		return fmt.Sprintf("%s (%s)", cleanName, cleanEmail)
	case cleanName != "":
		return cleanName
	case cleanEmail != "":
		return cleanEmail
	default:
		return "An authorized OTS user"
	}
}

func newMIMEBoundary() string {
	var b [mimeBoundaryRandomBytes]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("ots-boundary-%d", time.Now().UnixNano())
	}
	return "ots-" + hex.EncodeToString(b[:])
}

func effectiveSMTPDeadline(ctx context.Context) time.Time {
	deadline := time.Now().Add(defaultSMTPTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		return ctxDeadline
	}
	return deadline
}

func parseCleanEmail(raw string) (*mail.Address, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n") {
		return nil, errors.New("empty email or contains line breaks")
	}
	addr, err := mail.ParseAddress(trimmed)
	if err != nil || addr.Address == "" || !strings.Contains(addr.Address, "@") {
		return nil, errors.New("malformed email address")
	}
	if strings.ContainsAny(addr.Address, "\r\n") {
		return nil, errors.New("email contains line breaks")
	}
	return addr, nil
}

func sanitizeHeaderValue(s string) string {
	return strings.TrimSpace(strings.NewReplacer("\r", "", "\n", "").Replace(s))
}

func validateBaseURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" || u.User != nil || strings.ContainsAny(u.Host, " \t\r\n/@\\?#") {
		return "", fmt.Errorf("%w: empty or malformed base URL", ErrInvalidBaseURL)
	}
	scheme := strings.ToLower(u.Scheme)
	host := u.Hostname()
	isLoopback := host == "127.0.0.1" || host == "localhost" || host == "::1"
	if scheme != "https" && (scheme != "http" || !isLoopback) {
		return "", fmt.Errorf("%w: externalBaseUrl must use https:// (got %q)", ErrInvalidBaseURL, u.Scheme)
	}
	return scheme + "://" + u.Host, nil
}

func validateChannelOneSecretID(secretID string) error {
	trimmed := strings.TrimSpace(secretID)
	if trimmed == "" || len(trimmed) > maxSecretIDLength {
		return ErrInvalidSecretID
	}
	// Reject keys, URLs, query strings, paths, whitespace, and pipe/hash separators strictly.
	if strings.ContainsAny(trimmed, "|#?/&\\ \t\r\n:") {
		return ErrInvalidSecretID
	}
	return nil
}
