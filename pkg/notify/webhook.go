// Package notify delivers asynchronous sanitized audit webhooks, Dual-Channel (#secret_id only) SMTP alerts,
// and signed read-receipt tracking without ever exposing secret plaintext or decryption keys.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/edsilegxrepo/ots/pkg/audit"
)

const (
	defaultWebhookQueueSize  = 1024
	defaultWebhookTimeout    = 10 * time.Second
	defaultWebhookMaxRetries = 2
	webhookRetryDelay        = 150 * time.Millisecond
	httpServerErrorThreshold = 500
	httpClientErrorThreshold = 400
	httpRedirectThreshold    = 300
	maxWebhookRespDrain      = 4096
)

type (
	// WebhookEndpoint defines a configured outbound webhook subscriber driven by sanitized audit events.
	WebhookEndpoint struct {
		Name              string
		URL               string
		Secret            string //#nosec:G117 // Webhook HMAC signing secret
		Events            []string
		Format            string
		AllowInsecureHTTP bool
	}

	// WebhookOptions supplies lifecycle callbacks for metrics and logging.
	WebhookOptions struct {
		Logger       *slog.Logger
		OnDispatched func()
		OnDropped    func()
	}

	// WebhookDispatcher asynchronously fans out sanitized audit events to matching webhook endpoints.
	WebhookDispatcher struct {
		mu           sync.RWMutex
		ch           chan audit.Event
		closed       bool
		endpoints    []validatedWebhook
		client       *http.Client
		logger       *slog.Logger
		onDispatched func()
		onDropped    func()
		wg           sync.WaitGroup
	}

	validatedWebhook struct {
		name      string
		targetURL string
		secret    string //#nosec:G117 // HMAC secret
		events    map[string]bool
		format    string
	}
)

// NewWebhookDispatcher validates endpoints and starts an async worker draining queued audit events.
func NewWebhookDispatcher(endpoints []WebhookEndpoint, opts WebhookOptions) (*WebhookDispatcher, error) {
	if len(endpoints) == 0 {
		return nil, nil //nolint:nilnil // No webhooks configured is a valid no-op state
	}
	validated := make([]validatedWebhook, 0, len(endpoints))
	for i, ep := range endpoints {
		vw, err := validateWebhookEndpoint(ep)
		if err != nil {
			return nil, fmt.Errorf("webhook[%d] %q: %w", i, ep.Name, err)
		}
		validated = append(validated, vw)
	}

	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	d := &WebhookDispatcher{
		ch:        make(chan audit.Event, defaultWebhookQueueSize),
		endpoints: validated,
		client: &http.Client{
			Timeout: defaultWebhookTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		logger:       logger,
		onDispatched: opts.OnDispatched,
		onDropped:    opts.OnDropped,
	}
	d.wg.Go(d.drainLoop)
	return d, nil
}

// Close closes the queue and waits for pending webhook deliveries to complete cleanly.
func (d *WebhookDispatcher) Close() error {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	if !d.closed {
		d.closed = true
		close(d.ch)
	}
	d.mu.Unlock()
	d.wg.Wait()
	return nil
}

// Publish enqueues ev non-blockingly for subscribed webhook endpoints.
func (d *WebhookDispatcher) Publish(ev audit.Event) {
	if d == nil || strings.TrimSpace(ev.EventType) == "" {
		return
	}

	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed {
		d.recordDrop()
		return
	}
	select {
	case d.ch <- ev:
	default:
		d.recordDrop()
		d.logger.Warn("webhook event queue full; dropping event", "event_type", ev.EventType)
	}
}

func (d *WebhookDispatcher) deliverAll(ev audit.Event) {
	for _, ep := range d.endpoints {
		if !ep.matchesEvent(ev.EventType) {
			continue
		}
		if err := d.deliverOne(ep, ev); err != nil {
			d.recordDrop()
			d.logger.Error("delivering webhook event", "webhook", ep.name, "event_type", ev.EventType, "error", err)
		} else if d.onDispatched != nil {
			d.onDispatched()
		}
	}
}

func (d *WebhookDispatcher) deliverOne(ep validatedWebhook, ev audit.Event) error {
	body, err := formatWebhookBody(ep.format, ev)
	if err != nil {
		return fmt.Errorf("formatting webhook payload: %w", err)
	}

	var lastErr error
	for attempt := range defaultWebhookMaxRetries {
		if attempt > 0 {
			time.Sleep(webhookRetryDelay)
		}
		ctx, cancel := context.WithTimeout(context.Background(), defaultWebhookTimeout)
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, ep.targetURL, bytes.NewReader(body))
		if reqErr != nil {
			cancel()
			return fmt.Errorf("creating webhook HTTP request: %w", reqErr)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "ots-webhook/1.x")
		req.Header.Set("X-Ots-Event", ev.EventType)
		if ev.EventID != "" {
			req.Header.Set("X-Ots-Delivery", ev.EventID)
		}
		if ep.secret != "" {
			req.Header.Set("X-Ots-Signature-256", "sha256="+signHMACSHA256Hex(body, ep.secret))
		}

		resp, doErr := d.client.Do(req) //#nosec:G704 // Target URL is operator-configured and scheme-validated at startup
		if doErr != nil {
			cancel()
			lastErr = doErr
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxWebhookRespDrain))
		_ = resp.Body.Close()
		cancel()

		if resp.StatusCode < httpRedirectThreshold {
			return nil
		}
		lastErr = fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
		if resp.StatusCode < httpServerErrorThreshold {
			// Permanent 3xx redirect rejection or 4xx client rejection: do not retry
			return lastErr
		}
	}
	return fmt.Errorf("webhook delivery failed after retries: %w", lastErr)
}

func (d *WebhookDispatcher) drainLoop() {
	for ev := range d.ch {
		d.deliverAll(ev)
	}
}

func (d *WebhookDispatcher) recordDrop() {
	if d.onDropped != nil {
		d.onDropped()
	}
}

func (ep validatedWebhook) matchesEvent(evType string) bool {
	if len(ep.events) == 0 || ep.events["*"] {
		return true
	}
	return ep.events[strings.ToLower(strings.TrimSpace(evType))]
}

func formatWebhookBody(format string, ev audit.Event) ([]byte, error) {
	summary := fmt.Sprintf("OTS Event `%s`: path=`%s` status=`%d` backend=`%s` prefix=`%s` user=`%s`",
		ev.EventType,
		ev.Access.Path,
		ev.Access.StatusCode,
		ev.Resource.StorageBackend,
		ev.Resource.SecretIDPrefix,
		ev.Actor.User,
	)

	var raw []byte
	var err error
	switch format {
	case "slack":
		raw, err = json.Marshal(map[string]any{
			"text": summary,
		})
	case "teams":
		raw, err = json.Marshal(map[string]any{
			"@type":    "MessageCard",
			"@context": "https://schema.org/extensions",
			"summary":  summary,
			"title":    "OTS Security & Lifecycle Notification: " + ev.EventType,
			"text":     summary,
		})
	default:
		raw, err = json.Marshal(ev)
	}
	if err != nil {
		return nil, fmt.Errorf("marshaling webhook JSON: %w", err)
	}
	return raw, nil
}

func signHMACSHA256Hex(payload []byte, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil))
}

func validateWebhookEndpoint(ep WebhookEndpoint) (validatedWebhook, error) {
	rawURL := strings.TrimSpace(ep.URL)
	if rawURL == "" {
		return validatedWebhook{}, errors.New("webhook URL cannot be empty")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Hostname() == "" {
		return validatedWebhook{}, errors.New("invalid webhook URL")
	}
	scheme := strings.ToLower(parsed.Scheme)
	isLoopback := parsed.Hostname() == "127.0.0.1" || parsed.Hostname() == "localhost" || parsed.Hostname() == "::1"
	switch scheme {
	case "https":
	case "http":
		if !ep.AllowInsecureHTTP && !isLoopback {
			return validatedWebhook{}, errors.New("http:// webhook URLs require allowInsecureHTTP: true for non-loopback hosts")
		}
	default:
		return validatedWebhook{}, fmt.Errorf("unsupported webhook URL scheme %q", parsed.Scheme)
	}

	evMap := make(map[string]bool, len(ep.Events))
	for _, e := range ep.Events {
		if norm := strings.ToLower(strings.TrimSpace(e)); norm != "" {
			evMap[norm] = true
		}
	}
	format := strings.ToLower(strings.TrimSpace(ep.Format))
	switch format {
	case "", "json", "slack", "teams":
	default:
		return validatedWebhook{}, fmt.Errorf("unsupported webhook format %q", ep.Format)
	}
	if format == "" {
		format = "json"
	}

	name := strings.TrimSpace(ep.Name)
	if name == "" {
		name = parsed.Hostname()
	}

	return validatedWebhook{
		name:      name,
		targetURL: parsed.String(),
		secret:    ep.Secret,
		events:    evMap,
		format:    format,
	}, nil
}
