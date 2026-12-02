package metrics

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestMetricsCollectorAndHandler(t *testing.T) {
	// Creating multiple independent Collectors must never panic on global registry
	collector := New()
	collector2 := New()

	assert.NotNil(t, collector)
	assert.NotNil(t, collector2)

	// Exercise metric increment methods
	collector.CountSecretCreated()
	collector.CountSecretRead()
	collector.CountSecretCreateError("test_reason")
	collector.CountSecretReadError("not_found")
	collector.UpdateSecretsCount(42)
	collector.CountAuditEventDropped()

	// Test HTTP Handler serves recorded metrics
	handler := collector.Handler()
	assert.Implements(t, (*http.Handler)(nil), handler)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), "ots_secrets_created")
	assert.Contains(t, rec.Body.String(), "ots_secrets_stored 42")
	assert.Contains(t, rec.Body.String(), "ots_audit_events_dropped_total 1")
}
