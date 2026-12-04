package customization

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCustomizeLoadAndToJSON(t *testing.T) {
	// Test Load with empty filename
	c1, err := Load("")
	require.NoError(t, err)
	assert.Equal(t, "OTS - One Time Secrets", c1.AppTitle)
	assert.Equal(t, int64(defaultMaxSecretSize), c1.MaxSecretSize)
	assert.True(t, c1.IsSearchIndexDisabled())

	// Test ToJSON
	jsonStr, err := c1.ToJSON()
	require.NoError(t, err)
	assert.Contains(t, jsonStr, `"appTitle":"OTS - One Time Secrets"`)

	// Test Load with custom file
	tmpDir := t.TempDir()
	custPath := filepath.Join(tmpDir, "customize.yaml")
	yamlContent := []byte(`
appTitle: "Custom OTS Title"
acceptedFileTypes: "@images, .pdf"
disableSearchIndex: false
`)
	require.NoError(t, os.WriteFile(custPath, yamlContent, 0o600))

	c2, err := Load(custPath)
	require.NoError(t, err)
	assert.Equal(t, "Custom OTS Title", c2.AppTitle)
	assert.False(t, c2.IsSearchIndexDisabled())
	assert.Contains(t, c2.ResolvedAcceptedExtensions, ".png")
	assert.Contains(t, c2.ResolvedAcceptedExtensions, ".pdf")
}

func TestCustomizeDefaultMaxSecretSizeCalculation(t *testing.T) {
	// Verify defaultMaxSecretSize numeric bounds (65 MiB * 16 / 9 = 115.55 MiB = 121,168,782 bytes)
	expectedSize := int64(65 * 1024 * 1024 * 16 / 9)
	assert.Equal(t, int64(121168782), expectedSize)
	assert.Greater(t, int64(defaultMaxSecretSize), int64(100*1024*1024), "defaultMaxSecretSize must be greater than 100 MiB to support 64 MiB attachments")

	c, err := Load("")
	require.NoError(t, err)
	assert.Equal(t, expectedSize, c.MaxSecretSize)
}

func TestLoadTestDataReferenceCustomize(t *testing.T) {
	refPath := filepath.Join("..", "..", "tests", "config.yml")
	if _, err := os.Stat(refPath); os.IsNotExist(err) {
		refPath = filepath.Join("..", "..", "testdata", "config.yml")
		if _, err := os.Stat(refPath); os.IsNotExist(err) {
			t.Skip("tests/config.yml not found at path")
		}
	}

	cust, err := Load(refPath)
	require.NoError(t, err, "tests/config.yml must parse cleanly without errors")
	assert.Equal(t, "OTS - One Time Secrets", cust.AppTitle)
	assert.True(t, cust.DisablePoweredBy)
	assert.Len(t, cust.FooterLinks, 3)
	assert.Contains(t, cust.CustomBannerHTML, "Security Notice")
}

func TestCustomizeValidationMissingAndMIMEExpansion(t *testing.T) {
	tmpDir := t.TempDir()

	// Missing file applies defaults cleanly
	missingCust, err := LoadWithLogger(filepath.Join(tmpDir, "missing.yaml"), nil)
	require.NoError(t, err)
	assert.Equal(t, int64(defaultMaxSecretSize), missingCust.MaxSecretSize)
	assert.Positive(t, missingCust.RateLimitCreate)

	// Invalid YAML fails explicitly
	badYAML := filepath.Join(tmpDir, "bad.yaml")
	require.NoError(t, os.WriteFile(badYAML, []byte("maxSecretSize: [unclosed"), 0o600))
	_, badErr := LoadWithLogger(badYAML, nil)
	require.Error(t, badErr)

	// Negative clamping to safe defaults, subnet/proxy trimming, JSON FileGroupsPath, and MIME groups
	groupsPath := filepath.Join(tmpDir, "groups.json")
	require.NoError(t, os.WriteFile(groupsPath, []byte(`{"custom-docs": [".rst", ".adoc"]}`), 0o600))
	cfgPath := filepath.Join(tmpDir, "edge.yaml")
	require.NoError(t, os.WriteFile(cfgPath, []byte(`
maxSecretSize: -10
maxSecretReads: -3
rateLimitCreate: -5
metricsAllowedSubnets: [" 127.0.0.1/32 ", "", "10.0.0.0/8 "]
trustedProxies: [" 192.168.1.0/24 ", "not-an-ip"]
fileGroupsPath: "`+filepath.ToSlash(groupsPath)+`"
acceptedFileTypes: "@custom-docs, image/*, application/pdf"
`), 0o600))
	edgeCust, err := LoadWithLogger(cfgPath, nil)
	require.NoError(t, err)
	assert.Equal(t, int64(defaultMaxSecretSize), edgeCust.MaxSecretSize)
	assert.Equal(t, 0, edgeCust.MaxSecretReads)
	assert.Equal(t, defaultRateLimitCreate, edgeCust.RateLimitCreate)
	assert.Equal(t, []string{"127.0.0.1/32", "10.0.0.0/8"}, edgeCust.MetricsAllowedSubnets)
	assert.Contains(t, edgeCust.TrustedProxies, "192.168.1.0/24")
	assert.Contains(t, edgeCust.ResolvedAcceptedExtensions, ".rst")
	assert.Contains(t, edgeCust.ResolvedAcceptedExtensions, ".png")
	assert.Contains(t, edgeCust.ResolvedAcceptedExtensions, ".pdf")
}
