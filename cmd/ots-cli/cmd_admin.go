package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/edsilegxrepo/ots/pkg/audit"
	"github.com/edsilegxrepo/ots/pkg/auth"
	"github.com/edsilegxrepo/ots/pkg/client"
)

const (
	adminDefaultTimeout     = 15 * time.Second
	adminAuditFollowWait    = 2 * time.Second
	adminDefaultAuditLimit  = 50
	adminMaxFollowSeenCache = 1000
	adminMaxResponseBytes   = 4 * 1024 * 1024
	adminSHA256HexLength    = 64
	httpClientErrorStatus   = 400
)

type auditFollowCache struct {
	limit int
	order []string
	seen  map[string]struct{}
}

var (
	adminCmd = &cobra.Command{
		Use:   "admin",
		Short: "Operate protected OTS /api/admin endpoints (stats, audit, users, emergency purge)",
	}

	adminStatsCmd = &cobra.Command{
		Use:   "stats",
		Short: "Display live OTS instance telemetry and storage statistics",
		RunE:  runAdminStats,
	}

	adminAuditCmd = &cobra.Command{
		Use:   "audit",
		Short: "Inspect or tail sanitized NDJSON audit log events",
		RunE:  runAdminAudit,
	}

	adminPurgeCmd = &cobra.Command{
		Use:   "purge",
		Short: "Emergency-purge a secret by SHA-256 redis_key_hash or secret_id",
		RunE:  runAdminPurge,
	}

	adminUsersCmd = &cobra.Command{
		Use:   "users",
		Short: "Inspect or remove remote user directory accounts via /api/admin/users",
	}

	adminUsersListCmd = &cobra.Command{
		Use:   "list",
		Short: "List provisioned IAM user accounts",
		RunE:  runAdminUsersList,
	}

	adminUsersUpsertCmd = &cobra.Command{
		Use:     "upsert",
		Aliases: []string{"create"},
		Short:   "Create or update an IAM user account via POST /api/admin/users",
		RunE:    runAdminUsersUpsert,
	}

	adminUsersDeleteCmd = &cobra.Command{
		Use:   "delete",
		Short: "Delete a user account via DELETE /api/admin/users/{username}",
		RunE:  runAdminUsersDelete,
	}
)

func init() {
	defaultInstance := "http://127.0.0.1:3000"
	if inst := strings.TrimSpace(os.Getenv("OTS_INSTANCE")); inst != "" {
		defaultInstance = inst
	}

	rootCmd.AddCommand(adminCmd)
	adminCmd.AddCommand(adminStatsCmd, adminAuditCmd, adminPurgeCmd, adminUsersCmd)
	adminUsersCmd.AddCommand(adminUsersListCmd, adminUsersUpsertCmd, adminUsersDeleteCmd)

	adminCmd.PersistentFlags().String("instance", defaultInstance, "Base URL of the target OTS instance")
	adminCmd.PersistentFlags().String("token", "", "Bearer admin JWT or token sent in Authorization header")

	adminAuditCmd.Flags().Int("limit", adminDefaultAuditLimit, "Maximum number of audit events to fetch")
	adminAuditCmd.Flags().String("event-type", "", "Filter audit records by event_type")
	adminAuditCmd.Flags().String("user", "", "Filter audit records by actor user")
	adminAuditCmd.Flags().Bool("follow", false, "Continuously poll for newly appended audit events")

	adminPurgeCmd.Flags().String("hash", "", "SHA-256 redis_key_hash of the secret to purge")
	adminPurgeCmd.Flags().String("id", "", "Raw secret_id of the secret to purge")

	adminUsersUpsertCmd.Flags().String("username", "", "Username to create or update (required)")
	adminUsersUpsertCmd.Flags().String("provider", "local", "Auth provider: local, forwardauth, oidc, or ldap")
	adminUsersUpsertCmd.Flags().String("password", "", "Password for local accounts")
	adminUsersUpsertCmd.Flags().String("email", "", "User email address")
	adminUsersUpsertCmd.Flags().StringSlice("groups", nil, "Comma-separated or repeated RBAC group names")
	adminUsersUpsertCmd.Flags().Bool("disabled", false, "Mark account disabled")
	_ = adminUsersUpsertCmd.MarkFlagRequired("username")

	adminUsersDeleteCmd.Flags().String("username", "", "Username to delete (required)")
	_ = adminUsersDeleteCmd.MarkFlagRequired("username")
}

func buildAdminRequest(ctx context.Context, cmd *cobra.Command, method, target string, reqBody any) (*http.Request, error) {
	var bodyReader io.Reader
	if reqBody != nil {
		encoded, marshalErr := json.Marshal(reqBody)
		if marshalErr != nil {
			return nil, fmt.Errorf("marshaling admin request: %w", marshalErr)
		}
		bodyReader = bytes.NewReader(encoded)
	}

	req, err := http.NewRequestWithContext(ctx, method, target, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("constructing admin request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if tok, _ := cmd.Flags().GetString("token"); strings.TrimSpace(tok) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(tok))
	}
	return req, nil
}

func doAdminJSON(cmd *cobra.Command, method, apiPath string, reqBody, out any) error {
	instanceRaw, _ := cmd.Flags().GetString("instance")
	baseURL, err := url.Parse(strings.TrimSpace(instanceRaw))
	if err != nil || baseURL.Scheme == "" || baseURL.Host == "" {
		return fmt.Errorf("%w: invalid --instance URL %q", client.ErrInvalidURL, instanceRaw)
	}
	target := strings.TrimRight(baseURL.String(), "/") + apiPath

	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := adminDefaultTimeout
	if client.RequestTimeout > 0 {
		timeout = client.RequestTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := buildAdminRequest(ctx, cmd, method, target, reqBody)
	if err != nil {
		return err
	}

	httpClient, err := constructHTTPClient(cmd)
	if err != nil {
		return fmt.Errorf("constructing HTTP client: %w", err)
	}
	resp, err := httpClient.Do(req) //#nosec:G704 // Target URL is operator CLI --instance argument
	if err != nil {
		return fmt.Errorf("%w: %w", client.ErrNetwork, err)
	}
	defer func() { _ = resp.Body.Close() }()

	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, adminMaxResponseBytes))
	if err != nil {
		return fmt.Errorf("reading admin API response: %w", err)
	}
	if resp.StatusCode >= httpClientErrorStatus {
		return mapAdminHTTPError(resp.StatusCode, rawResp)
	}
	if out != nil {
		if err := json.Unmarshal(rawResp, out); err != nil {
			return fmt.Errorf("decoding admin JSON response: %w", err)
		}
	}
	return nil
}

func mapAdminHTTPError(status int, body []byte) error {
	msg := strings.TrimSpace(string(body))
	var parsed map[string]any
	if json.Unmarshal(body, &parsed) == nil {
		if e, ok := parsed["error"].(string); ok && e != "" {
			msg = e
		}
	}
	switch status {
	case http.StatusBadRequest:
		return fmt.Errorf("%w: %s", client.ErrInvalidInput, msg)
	case http.StatusUnauthorized:
		return fmt.Errorf("%w: %s", client.ErrUnauthorized, msg)
	case http.StatusForbidden:
		return fmt.Errorf("%w: %s", client.ErrForbidden, msg)
	case http.StatusNotFound:
		return fmt.Errorf("%w: %s", client.ErrSecretNotFound, msg)
	case http.StatusTooManyRequests:
		return fmt.Errorf("%w: %s", client.ErrRateLimited, msg)
	default:
		return fmt.Errorf("admin API HTTP %d: %s", status, msg)
	}
}

func writeIndentedJSON(w io.Writer, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("formatting JSON output: %w", err)
	}
	if _, err = fmt.Fprintln(w, string(raw)); err != nil {
		return fmt.Errorf("writing JSON output: %w", err)
	}
	return nil
}

func newAuditFollowCache(limit int) *auditFollowCache {
	return &auditFollowCache{
		limit: limit,
		order: make([]string, 0, min(limit, adminMaxFollowSeenCache)),
		seen:  make(map[string]struct{}),
	}
}

func (c *auditFollowCache) add(id string) {
	if c == nil || id == "" {
		return
	}
	if _, exists := c.seen[id]; exists {
		return
	}
	if c.limit > 0 && len(c.order) >= c.limit {
		oldest := c.order[0]
		copy(c.order, c.order[1:])
		c.order = c.order[:len(c.order)-1]
		delete(c.seen, oldest)
	}
	c.order = append(c.order, id)
	c.seen[id] = struct{}{}
}

func (c *auditFollowCache) has(id string) bool {
	if c == nil || id == "" {
		return false
	}
	_, ok := c.seen[id]
	return ok
}

func buildAdminAuditPath(cmd *cobra.Command) (string, error) {
	limit, _ := cmd.Flags().GetInt("limit")
	if limit <= 0 {
		return "", fmt.Errorf("%w: --limit must be positive", client.ErrInvalidInput)
	}
	evType, _ := cmd.Flags().GetString("event-type")
	userFilter, _ := cmd.Flags().GetString("user")

	q := url.Values{}
	q.Set("limit", strconv.Itoa(limit))
	if trimmedType := strings.TrimSpace(evType); trimmedType != "" {
		q.Set("event_type", trimmedType)
	}
	if trimmedUser := strings.TrimSpace(userFilter); trimmedUser != "" {
		q.Set("user", trimmedUser)
	}
	return "/api/admin/audit?" + q.Encode(), nil
}

func fetchAndPrintAuditPage(cmd *cobra.Command, apiPath string, seen *auditFollowCache) error {
	var payload struct {
		Events []audit.Event `json:"events"`
	}
	if err := doAdminJSON(cmd, http.MethodGet, apiPath, nil, &payload); err != nil {
		return err
	}
	// Server returns newest first; print chronological order so terminal stream reads top-to-bottom.
	chronological := slices.Clone(payload.Events)
	slices.Reverse(chronological)
	for _, ev := range chronological {
		if seen.has(ev.EventID) {
			continue
		}
		line, err := json.Marshal(ev)
		if err != nil {
			return fmt.Errorf("marshaling audit event: %w", err)
		}
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(line))
		seen.add(ev.EventID)
	}
	return nil
}

func runAdminAudit(cmd *cobra.Command, _ []string) error {
	cmd.SilenceUsage = true
	follow, _ := cmd.Flags().GetBool("follow")
	apiPath, err := buildAdminAuditPath(cmd)
	if err != nil {
		return err
	}

	var seen *auditFollowCache
	if follow {
		seen = newAuditFollowCache(adminMaxFollowSeenCache)
	}
	for {
		if err := fetchAndPrintAuditPage(cmd, apiPath, seen); err != nil {
			return err
		}
		if !follow {
			return nil
		}
		ctx := cmd.Context()
		if ctx == nil {
			ctx = context.Background()
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(adminAuditFollowWait):
		}
	}
}

func runAdminPurge(cmd *cobra.Command, _ []string) error {
	cmd.SilenceUsage = true
	hash, _ := cmd.Flags().GetString("hash")
	id, _ := cmd.Flags().GetString("id")
	cleanHash := strings.ToLower(strings.TrimSpace(hash))
	cleanID := strings.TrimSpace(id)
	if (cleanHash == "" && cleanID == "") || (cleanHash != "" && cleanID != "") {
		return fmt.Errorf("%w: specify exactly one of --hash or --id", client.ErrInvalidInput)
	}
	if cleanHash != "" {
		if _, err := hex.DecodeString(cleanHash); len(cleanHash) != adminSHA256HexLength || err != nil {
			return fmt.Errorf("%w: --hash must be a 64-character SHA-256 hex digest", client.ErrInvalidInput)
		}
	}

	var out map[string]any
	req := map[string]string{
		"redis_key_hash": cleanHash,
		"secret_id":      cleanID,
	}
	if err := doAdminJSON(cmd, http.MethodPost, "/api/admin/purge", req, &out); err != nil {
		return err
	}
	return writeIndentedJSON(cmd.OutOrStdout(), out)
}

func runAdminStats(cmd *cobra.Command, _ []string) error {
	cmd.SilenceUsage = true
	var out map[string]any
	if err := doAdminJSON(cmd, http.MethodGet, "/api/admin/stats", nil, &out); err != nil {
		return err
	}
	return writeIndentedJSON(cmd.OutOrStdout(), out)
}

func runAdminUsersUpsert(cmd *cobra.Command, _ []string) error {
	cmd.SilenceUsage = true
	username, _ := cmd.Flags().GetString("username")
	username = strings.TrimSpace(username)
	if username == "" {
		return fmt.Errorf("%w: --username must not be blank", client.ErrInvalidInput)
	}
	provider, _ := cmd.Flags().GetString("provider")
	password, _ := cmd.Flags().GetString("password")

	req := map[string]any{
		"username": username,
		"provider": strings.TrimSpace(provider),
	}
	if password != "" {
		req["password"] = password
	}
	if cmd.Flags().Changed("email") {
		email, _ := cmd.Flags().GetString("email")
		req["email"] = email
	}
	if cmd.Flags().Changed("groups") {
		groups, _ := cmd.Flags().GetStringSlice("groups")
		req["groups"] = groups
	}
	if cmd.Flags().Changed("disabled") {
		disabled, _ := cmd.Flags().GetBool("disabled")
		req["disabled"] = disabled
	}

	var out map[string]any
	if err := doAdminJSON(cmd, http.MethodPost, "/api/admin/users", req, &out); err != nil {
		return err
	}
	return writeIndentedJSON(cmd.OutOrStdout(), out)
}

func runAdminUsersDelete(cmd *cobra.Command, _ []string) error {
	cmd.SilenceUsage = true
	username, _ := cmd.Flags().GetString("username")
	username = strings.TrimSpace(username)
	if username == "" {
		return fmt.Errorf("%w: --username must not be blank", client.ErrInvalidInput)
	}
	var out map[string]any
	if err := doAdminJSON(cmd, http.MethodDelete, "/api/admin/users/"+url.PathEscape(username), nil, &out); err != nil {
		return err
	}
	return writeIndentedJSON(cmd.OutOrStdout(), out)
}

func runAdminUsersList(cmd *cobra.Command, _ []string) error {
	cmd.SilenceUsage = true
	var out struct {
		Users []auth.UserRecord `json:"users"`
		Count int               `json:"count"`
	}
	if err := doAdminJSON(cmd, http.MethodGet, "/api/admin/users", nil, &out); err != nil {
		return err
	}
	return writeIndentedJSON(cmd.OutOrStdout(), out)
}
