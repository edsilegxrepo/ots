// Package metrics provides an abstraction around metrics collection
// in order to bundle all metrics related calls in one location
package metrics

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

const (
	metricSecretsCreated      = "secrets_created"
	metricSecretsRead         = "secrets_read"
	metricSecretsCreateErrors = "secrets_create_errors"
	metricsSecretsReadErrors  = "secrets_read_errors"
	metricsSecretsStored      = "secrets_stored"
	metricAuditEventsDropped  = "audit_events_dropped_total"
	metricWebhooksDispatched  = "webhooks_dispatched_total"
	metricWebhooksDropped     = "webhooks_dropped_total"
	metricNotificationsSent   = "notifications_sent_total"

	labelReason = "reason"

	namespace = "ots"
)

type (
	// Collector contains all required methods to collect metrics
	// and to populate them into an isolated Prometheus registry and Handler.
	Collector struct {
		registry            *prometheus.Registry
		handler             http.Handler
		secretsCreated      prometheus.Counter
		secretsRead         prometheus.Counter
		secretsCreateErrors *prometheus.CounterVec
		secretsReadErrors   *prometheus.CounterVec
		secretsStored       prometheus.Gauge
		auditEventsDropped  prometheus.Counter
		webhooksDispatched  prometheus.Counter
		webhooksDropped     prometheus.Counter
		notificationsSent   prometheus.Counter
	}
)

var defaultRegistry = prometheus.NewRegistry()

// Handler returns a fallback Prometheus HTTP handler for the default registry.
func Handler() http.Handler { return promhttp.HandlerFor(defaultRegistry, promhttp.HandlerOpts{}) }

// New creates a new Collector backed by its own isolated Prometheus registry so multiple
// server/test instances never collide on prometheus.DefaultRegisterer.
func New() *Collector {
	return NewWithRegistry(prometheus.NewRegistry())
}

// NewWithRegistry creates a new Collector registered on the supplied Prometheus registry.
func NewWithRegistry(reg *prometheus.Registry) *Collector {
	if reg == nil {
		reg = prometheus.NewRegistry()
	}
	factory := promauto.With(reg)
	return &Collector{
		registry: reg,
		handler:  promhttp.HandlerFor(reg, promhttp.HandlerOpts{}),
		secretsCreated: factory.NewCounter(prometheus.CounterOpts{
			Namespace: namespace,
			Name:      metricSecretsCreated,
			Help:      "number of successfully created secrets",
		}),

		secretsRead: factory.NewCounter(prometheus.CounterOpts{
			Namespace: namespace,
			Name:      metricSecretsRead,
			Help:      "number of fetched (and destroyed) secrets",
		}),

		secretsCreateErrors: factory.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace,
			Name:      metricSecretsCreateErrors,
			Help:      "number of errors on secret creation for each reason",
		}, []string{labelReason}),

		secretsReadErrors: factory.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace,
			Name:      metricsSecretsReadErrors,
			Help:      "number of read-errors for each reason",
		}, []string{labelReason}),

		secretsStored: factory.NewGauge(prometheus.GaugeOpts{
			Namespace: namespace,
			Name:      metricsSecretsStored,
			Help:      "number of secrets currently held in the backend store",
		}),

		auditEventsDropped: factory.NewCounter(prometheus.CounterOpts{
			Namespace: namespace,
			Name:      metricAuditEventsDropped,
			Help:      "number of audit events dropped due to full async queue or write errors",
		}),

		webhooksDispatched: factory.NewCounter(prometheus.CounterOpts{
			Namespace: namespace,
			Name:      metricWebhooksDispatched,
			Help:      "number of outbound event webhook deliveries attempted",
		}),

		webhooksDropped: factory.NewCounter(prometheus.CounterOpts{
			Namespace: namespace,
			Name:      metricWebhooksDropped,
			Help:      "number of outbound webhook events dropped or permanently failed",
		}),

		notificationsSent: factory.NewCounter(prometheus.CounterOpts{
			Namespace: namespace,
			Name:      metricNotificationsSent,
			Help:      "number of server-side Dual-Channel email notifications and read receipts sent",
		}),
	}
}

// CountAuditEventDropped records that an asynchronous audit event was dropped.
func (c *Collector) CountAuditEventDropped() {
	if c != nil && c.auditEventsDropped != nil {
		c.auditEventsDropped.Inc()
	}
}

// CountNotificationSent records a successful server-side notification dispatch.
func (c *Collector) CountNotificationSent() {
	if c != nil && c.notificationsSent != nil {
		c.notificationsSent.Inc()
	}
}

// CountSecretCreateError signalizes an error occurred during secret
// creation. The reason must not be the error.Error() but a simple
// static string describing the error.
func (c *Collector) CountSecretCreateError(reason string) {
	c.secretsCreateErrors.WithLabelValues(reason).Inc()
}

// CountSecretCreated signalizes a secret has successfully been created
func (c *Collector) CountSecretCreated() { c.secretsCreated.Inc() }

// CountSecretRead signalizes a secret has successfully been read and destroyed
func (c *Collector) CountSecretRead() { c.secretsRead.Inc() }

// CountSecretReadError signalizes an error occurred during secret
// read. The reason must not be the error.Error() but a simple
// static string describing the error.
func (c *Collector) CountSecretReadError(reason string) {
	c.secretsReadErrors.WithLabelValues(reason).Inc()
}

// CountWebhookDispatched increments the outbound webhook delivery attempt counter.
func (c *Collector) CountWebhookDispatched() {
	if c != nil && c.webhooksDispatched != nil {
		c.webhooksDispatched.Inc()
	}
}

// CountWebhookDropped increments the dropped or permanently failed webhook counter.
func (c *Collector) CountWebhookDropped() {
	if c != nil && c.webhooksDropped != nil {
		c.webhooksDropped.Inc()
	}
}

// Handler returns the Prometheus HTTP handler bound to this Collector's isolated registry.
func (c *Collector) Handler() http.Handler {
	if c != nil && c.handler != nil {
		return c.handler
	}
	return Handler()
}

// UpdateSecretsCount sets the current amount of secrets stored in the
// backend storage
func (c *Collector) UpdateSecretsCount(count int64) {
	c.secretsStored.Set(float64(count))
}
