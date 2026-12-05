package auth

import (
	"fmt"
	"time"

	"gopkg.in/yaml.v3"
)

// UserIdentity represents a normalized authenticated caller in the OTS engine.
type UserIdentity struct {
	Username            string    `json:"username"`
	Email               string    `json:"email,omitempty"`
	Groups              []string  `json:"groups"`
	GroupsFromDirectory bool      `json:"groupsFromDirectory,omitempty"`
	Provider            string    `json:"provider"` // "forwardauth", "ldap", "local", "oidc"
	AuthTime            time.Time `json:"authTime"`
}

// UserRecord represents an account stored in /etc/ots/users.yaml.
type UserRecord struct {
	Username  string    `yaml:"username" json:"username"`
	Provider  string    `yaml:"provider" json:"provider"` // Default: "local"
	Hash      string    `yaml:"hash,omitempty" json:"hash,omitempty"`
	Email     string    `yaml:"email,omitempty" json:"email,omitempty"`
	Groups    []string  `yaml:"groups" json:"groups"`
	Disabled  bool      `yaml:"disabled" json:"disabled"`
	CreatedAt time.Time `yaml:"createdAt" json:"createdAt"`
}

// UserDirectory represents the structure of /etc/ots/users.yaml.
type UserDirectory struct {
	Users []UserRecord `yaml:"users" json:"users"`
}

// FeaturePolicy defines capability-specific group and user permissions in iam.yaml.
type FeaturePolicy struct {
	AllowedGroups []string `yaml:"allowedGroups" json:"allowedGroups"`
	AllowedUsers  []string `yaml:"allowedUsers,omitempty" json:"allowedUsers,omitempty"`
	MaxSizeBytes  int64    `yaml:"maxSizeBytes,omitempty" json:"maxSizeBytes,omitempty"`
}

// IAMPolicy defines global and feature authorization rules in iam.yaml.
type IAMPolicy struct {
	DefaultPolicy         string                   `yaml:"defaultPolicy" json:"defaultPolicy"` // "deny" or "allow"
	AllowedGroups         []string                 `yaml:"allowedGroups" json:"allowedGroups"`
	AdminGroups           []string                 `yaml:"adminGroups,omitempty" json:"adminGroups,omitempty"`
	FeaturePolicies       map[string]FeaturePolicy `yaml:"featurePolicies,omitempty" json:"featurePolicies,omitempty"`
	UserRateLimit         int                      `yaml:"userRateLimit,omitempty" json:"userRateLimit,omitempty"`
	UserRateWindowSeconds int                      `yaml:"userRateWindowSeconds,omitempty" json:"userRateWindowSeconds,omitempty"`
}

// WebhookConfig defines an outbound event webhook subscription driven by sanitized OTS audit events.
type WebhookConfig struct {
	Name              string   `yaml:"name,omitempty" json:"name,omitempty"`
	URL               string   `yaml:"url" json:"url"`
	Secret            string   `yaml:"secret,omitempty" json:"secret,omitempty"` //#nosec:G117 // HMAC signing secret
	Events            []string `yaml:"events,omitempty" json:"events,omitempty"`
	Format            string   `yaml:"format,omitempty" json:"format,omitempty"` // "json" (default), "slack", "teams"
	AllowInsecureHTTP bool     `yaml:"allowInsecureHTTP,omitempty" json:"allowInsecureHTTP,omitempty"`
}

// SMTPConfig configures server-side Dual-Channel (#secret_id only) notification and Read Receipt emails.
type SMTPConfig struct {
	Enabled                   bool     `yaml:"enabled" json:"enabled"`
	Host                      string   `yaml:"host" json:"host"`
	Port                      int      `yaml:"port" json:"port"`
	Username                  string   `yaml:"username,omitempty" json:"username,omitempty"`
	Password                  string   `yaml:"password,omitempty" json:"password,omitempty"` //#nosec:G117 // SMTP credential
	From                      string   `yaml:"from" json:"from"`
	ExternalBaseURL           string   `yaml:"externalBaseUrl,omitempty" json:"externalBaseUrl,omitempty"`
	AllowedRecipientDomains   []string `yaml:"allowedRecipientDomains,omitempty" json:"allowedRecipientDomains,omitempty"`
	UserEmailRateLimit        int      `yaml:"userEmailRateLimit,omitempty" json:"userEmailRateLimit,omitempty"`
	UserEmailWindowSeconds    int      `yaml:"userEmailWindowSeconds,omitempty" json:"userEmailWindowSeconds,omitempty"`
	RecipientRateLimit        int      `yaml:"recipientRateLimit,omitempty" json:"recipientRateLimit,omitempty"`
	RecipientWindowSeconds    int      `yaml:"recipientWindowSeconds,omitempty" json:"recipientWindowSeconds,omitempty"`
	MaxNotificationsPerSecret int      `yaml:"maxNotificationsPerSecret,omitempty" json:"maxNotificationsPerSecret,omitempty"`
	AllowUnauthenticated      bool     `yaml:"allowUnauthenticated,omitempty" json:"allowUnauthenticated,omitempty"`
	AllowOpenRecipients       bool     `yaml:"allowOpenRecipients,omitempty" json:"allowOpenRecipients,omitempty"`
	RequireTLS                bool     `yaml:"requireTls,omitempty" json:"requireTls,omitempty"`
	NotifySigningSecret       string   `yaml:"notifySigningSecret,omitempty" json:"notifySigningSecret,omitempty"` //#nosec:G117 // HMAC signing secret
	ImplicitTLS               bool     `yaml:"implicitTls,omitempty" json:"implicitTls,omitempty"`
	AllowInsecureTLS          bool     `yaml:"allowInsecureTls,omitempty" json:"allowInsecureTls,omitempty"`
}

// ReadReceiptConfig configures signed status tracking and reveal notifications.
type ReadReceiptConfig struct {
	Enabled       bool   `yaml:"enabled" json:"enabled"`
	SigningSecret string `yaml:"signingSecret,omitempty" json:"signingSecret,omitempty"` //#nosec:G117 // HMAC signing secret
	EmailOnReveal bool   `yaml:"emailOnReveal,omitempty" json:"emailOnReveal,omitempty"`
}

// NotificationsConfig holds Phase 9C webhook, SMTP Dual-Channel email, and Read Receipt settings in iam.yaml.
type NotificationsConfig struct {
	Webhooks     []WebhookConfig   `yaml:"webhooks,omitempty" json:"webhooks,omitempty"`
	SMTP         SMTPConfig        `yaml:"smtp,omitempty" json:"smtp,omitzero"`
	ReadReceipts ReadReceiptConfig `yaml:"readReceipts,omitempty" json:"readReceipts,omitzero"`
}

// ForwardAuthConfig holds settings for the ForwardAuth HTTP header connector.
type ForwardAuthConfig struct {
	Enabled         bool     `yaml:"enabled" json:"enabled"`
	UserHeader      string   `yaml:"userHeader" json:"userHeader"`           // Default: "Remote-User"
	EmailHeader     string   `yaml:"emailHeader" json:"emailHeader"`         // Default: "Remote-Email"
	GroupsHeader    string   `yaml:"groupsHeader" json:"groupsHeader"`       // Default: "Remote-Groups"
	HeaderDelimiter string   `yaml:"headerDelimiter" json:"headerDelimiter"` // Default: ","
	TrustedProxies  []string `yaml:"trustedProxies" json:"trustedProxies"`
}

// LDAPConfig holds settings for native Active Directory / OpenLDAP authentication via LDAPS or mandatory StartTLS.
type LDAPConfig struct {
	Enabled               bool     `yaml:"enabled" json:"enabled"`
	URLs                  []string `yaml:"urls" json:"urls"`
	StartTLS              bool     `yaml:"startTls,omitempty" json:"startTls,omitempty"`
	AllowInsecureTLS      bool     `yaml:"allowInsecureTls,omitempty" json:"allowInsecureTls,omitempty"`
	CAFile                string   `yaml:"caFile,omitempty" json:"caFile,omitempty"`
	BindDN                string   `yaml:"bindDn,omitempty" json:"bindDn,omitempty"`
	BindPassword          string   `yaml:"bindPassword,omitempty" json:"bindPassword,omitempty"` //#nosec:G117 // Protected service bind secret (supports v1:gcm: or LDAP_BIND_PASSWORD)
	BindPasswordBytes     []byte   `yaml:"-" json:"-"`
	UserBaseDN            string   `yaml:"userBaseDn" json:"userBaseDn"`
	GroupBaseDN           string   `yaml:"groupBaseDn,omitempty" json:"groupBaseDn,omitempty"`
	UserFilter            string   `yaml:"userFilter,omitempty" json:"userFilter,omitempty"`
	UsernameAttribute     string   `yaml:"usernameAttribute,omitempty" json:"usernameAttribute,omitempty"`
	EmailAttribute        string   `yaml:"emailAttribute,omitempty" json:"emailAttribute,omitempty"`
	GroupAttribute        string   `yaml:"groupAttribute,omitempty" json:"groupAttribute,omitempty"`
	NestedGroupSearch     bool     `yaml:"nestedGroupSearch,omitempty" json:"nestedGroupSearch,omitempty"`
	DialTimeoutSeconds    int      `yaml:"dialTimeoutSeconds,omitempty" json:"dialTimeoutSeconds,omitempty"`
	RequestTimeoutSeconds int      `yaml:"requestTimeoutSeconds,omitempty" json:"requestTimeoutSeconds,omitempty"`
}

// LocalAuthConfig holds settings for local user authentication.
type LocalAuthConfig struct {
	Enabled bool `yaml:"enabled" json:"enabled"`
}

// OIDCConfig holds settings for OpenID Connect (PKCE + Bearer JWT) federation.
type OIDCConfig struct {
	Enabled            bool     `yaml:"enabled" json:"enabled"`
	Issuer             string   `yaml:"issuer" json:"issuer"`
	ClientID           string   `yaml:"clientId" json:"clientId"`
	ClientSecret       string   `yaml:"clientSecret,omitempty" json:"clientSecret,omitempty"` //#nosec:G117 // OIDC confidential client credential
	RedirectURL        string   `yaml:"redirectUrl,omitempty" json:"redirectUrl,omitempty"`
	Scopes             []string `yaml:"scopes,omitempty" json:"scopes,omitempty"`
	UsernameClaim      string   `yaml:"usernameClaim,omitempty" json:"usernameClaim,omitempty"`
	EmailClaim         string   `yaml:"emailClaim,omitempty" json:"emailClaim,omitempty"`
	GroupsClaim        string   `yaml:"groupsClaim,omitempty" json:"groupsClaim,omitempty"`
	Audience           string   `yaml:"audience,omitempty" json:"audience,omitempty"`
	HTTPTimeoutSeconds int      `yaml:"httpTimeoutSeconds,omitempty" json:"httpTimeoutSeconds,omitempty"`
}

// IAMConnectors holds all configured authentication connectors.
type IAMConnectors struct {
	Local       LocalAuthConfig   `yaml:"local" json:"local"`
	ForwardAuth ForwardAuthConfig `yaml:"forwardauth" json:"forwardauth"`
	OIDC        OIDCConfig        `yaml:"oidc" json:"oidc"`
	LDAP        LDAPConfig        `yaml:"ldap" json:"ldap"`
}

// IAMConfig represents the root configuration structure for iam.yaml.
type IAMConfig struct {
	Enabled                 bool                `yaml:"enabled" json:"enabled"`
	MasterKeyFile           string              `yaml:"masterKeyFile,omitempty" json:"masterKeyFile,omitempty"`
	RequireEncryptedSecrets bool                `yaml:"requireEncryptedSecrets,omitempty" json:"requireEncryptedSecrets,omitempty"`
	ProtectedEndpoints      []string            `yaml:"protectedEndpoints" json:"protectedEndpoints"`
	UsersFilePath           string              `yaml:"usersFilePath" json:"usersFilePath"`
	Connector               string              `yaml:"connector" json:"connector"` // "forwardauth", "local", "oidc", "ldap", "multi"
	Policy                  IAMPolicy           `yaml:"policy" json:"policy"`
	Connectors              IAMConnectors       `yaml:"connectors" json:"connectors"`
	Notifications           NotificationsConfig `yaml:"notifications,omitempty" json:"notifications,omitzero"`
}

// IAMConfigFileWrapper handles unmarshaling files wrapped under the top-level 'iam:' YAML key.
type IAMConfigFileWrapper struct {
	IAM *IAMConfig `yaml:"iam" json:"iam"`
}

// LoadIAMConfig reads and unmarshals iam.yaml supporting both top-level 'iam:' and direct root schemas.
func LoadIAMConfig(data []byte) (IAMConfig, error) {
	var wrapper IAMConfigFileWrapper
	if err := yaml.Unmarshal(data, &wrapper); err == nil && wrapper.IAM != nil {
		return *wrapper.IAM, nil
	}

	var direct IAMConfig
	if err := yaml.Unmarshal(data, &direct); err != nil {
		return IAMConfig{}, fmt.Errorf("yaml unmarshal iam config: %w", err)
	}

	return direct, nil
}
