// Package canter is the provider-neutral Go client for Canter's agent-facing
// control plane. It exposes governed System and Change operations, never cloud
// provider credentials or raw infrastructure APIs.
package canter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var ErrAuthorizationPending = errors.New("agent authorization is still pending")

type Client struct {
	baseURL string
	http    *http.Client
}

func New(baseURL string, httpClient *http.Client) (*Client, error) {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if strings.ContainsAny(baseURL, "?#") {
		return nil, fmt.Errorf("Canter URL must be an absolute http or https URL without credentials, query, or fragment")
	}
	parsed, err := url.Parse(baseURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return nil, fmt.Errorf("Canter URL must be an absolute http or https URL without credentials, query, or fragment")
	}
	ambiguous := parsed.EscapedPath() != parsed.Path || strings.Contains(parsed.Path, "\\") || strings.Contains(parsed.Path, "//")
	for _, segment := range strings.Split(parsed.Path, "/") {
		if segment == "." || segment == ".." {
			ambiguous = true
		}
	}
	if ambiguous {
		return nil, fmt.Errorf("Canter URL path must not contain encoding, dot segments, backslashes, or doubled separators")
	}
	if parsed.Scheme == "http" && !loopback(parsed.Hostname()) {
		return nil, fmt.Errorf("Canter URL must use https outside loopback development")
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 20 * time.Second}
	} else {
		clone := *httpClient
		httpClient = &clone
	}
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{baseURL: baseURL, http: httpClient}, nil
}

func loopback(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (c *Client) BaseURL() string { return c.baseURL }
func (c *Client) MCPURL() string  { return c.baseURL + "/mcp" }

type Authority struct {
	Inspect   bool   `json:"inspect"`
	Draft     bool   `json:"draft"`
	ApplyMode string `json:"applyMode"`
}

type BeginInput struct {
	Name      string    `json:"name"`
	Harness   string    `json:"harness"`
	Authority Authority `json:"authority"`
}

type DeviceAuthorization struct {
	DeviceCode      string    `json:"deviceCode"`
	UserCode        string    `json:"userCode"`
	VerificationURI string    `json:"verificationUri"`
	ExpiresAt       time.Time `json:"expiresAt"`
	IntervalSeconds int       `json:"intervalSeconds"`
}

type Installation struct {
	ID          string     `json:"id"`
	WorkspaceID string     `json:"workspaceId"`
	Name        string     `json:"name"`
	Harness     string     `json:"harness"`
	Authority   Authority  `json:"authority"`
	CreatedAt   time.Time  `json:"createdAt"`
	LastSeenAt  *time.Time `json:"lastSeenAt,omitempty"`
	RevokedAt   *time.Time `json:"revokedAt,omitempty"`
}

type Session struct {
	ID             string    `json:"id"`
	InstallationID string    `json:"installationId"`
	ClientInstance string    `json:"clientInstance,omitempty"`
	CreatedAt      time.Time `json:"createdAt"`
	LastSeenAt     time.Time `json:"lastSeenAt"`
	ExpiresAt      time.Time `json:"expiresAt"`
}

type TokenPair struct {
	AccessToken  string       `json:"accessToken"`
	TokenType    string       `json:"tokenType"`
	ExpiresIn    int          `json:"expiresIn"`
	RefreshToken string       `json:"refreshToken"`
	Installation Installation `json:"installation"`
	Session      Session      `json:"session"`
}

type Identity struct {
	Installation Installation `json:"installation"`
	Session      Session      `json:"session"`
}

type Bootstrap struct {
	ProtocolVersion           string            `json:"protocolVersion"`
	Installation              Installation      `json:"installation"`
	Session                   Session           `json:"session"`
	Workspace                 json.RawMessage   `json:"workspace"`
	Systems                   []json.RawMessage `json:"systems"`
	Changes                   []json.RawMessage `json:"changes"`
	ChangesHasMore            bool              `json:"changesHasMore"`
	ChangesNextCursor         string            `json:"changesNextCursor,omitempty"`
	PendingChanges            []json.RawMessage `json:"pendingChanges"`
	PendingChangesHasMore     bool              `json:"pendingChangesHasMore"`
	PendingChangesNextCursor  string            `json:"pendingChangesNextCursor,omitempty"`
	InitialDeployments        []json.RawMessage `json:"initialDeployments"`
	InitialDeploymentsHasMore bool              `json:"initialDeploymentsHasMore"`
	InitialDeploymentsCursor  string            `json:"initialDeploymentsNextCursor,omitempty"`
	Capabilities              json.RawMessage   `json:"capabilities"`
	Incidents                 []json.RawMessage `json:"incidents"`
}

type ChangeRequest struct {
	APIVersion string            `json:"apiVersion"`
	Kind       string            `json:"kind"`
	Metadata   ChangeMetadata    `json:"metadata"`
	Spec       ChangeRequestSpec `json:"spec"`
}

type ChangeMetadata struct {
	Name string `json:"name"`
}

type ChangeRequestSpec struct {
	System       string              `json:"system"`
	Summary      string              `json:"summary"`
	Release      *ReleaseRequest     `json:"release,omitempty"`
	Scale        *ScaleRequest       `json:"scale,omitempty"`
	Migration    *MigrationRequest   `json:"migration,omitempty"`
	Verification VerificationRequest `json:"verification"`
}

type ReleaseRequest struct {
	Artifact       string            `json:"artifact,omitempty"`
	ArtifactSHA256 string            `json:"artifactSha256,omitempty"`
	Command        []string          `json:"command"`
	Environment    map[string]string `json:"environment,omitempty"`
	HealthPath     string            `json:"healthPath"`
	PublicPort     int               `json:"publicPort"`
}

type ScaleRequest struct {
	Service    string `json:"service"`
	Replicas   int    `json:"replicas"`
	ForSeconds int    `json:"forSeconds,omitempty"`
}

type MigrationRequest struct {
	Path    string `json:"path"`
	ID      string `json:"id"`
	Service string `json:"service"`
}

type VerificationRequest struct {
	Method         string `json:"method"`
	Path           string `json:"path"`
	ExpectedStatus int    `json:"expectedStatus"`
	BodyContains   string `json:"bodyContains,omitempty"`
}

type Change struct {
	ID         string            `json:"id"`
	System     string            `json:"system"`
	Summary    string            `json:"summary"`
	Phase      string            `json:"phase"`
	Digest     string            `json:"digest"`
	Plan       json.RawMessage   `json:"plan"`
	Operations []json.RawMessage `json:"operations"`
	Evidence   []json.RawMessage `json:"evidence,omitempty"`
	Execution  json.RawMessage   `json:"execution,omitempty"`
}

type MCPResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
}

func (c *Client) BeginDeviceAuthorization(ctx context.Context, input BeginInput) (DeviceAuthorization, error) {
	var out DeviceAuthorization
	err := c.do(ctx, http.MethodPost, "/v1/device/authorizations", "", input, &out)
	return out, err
}

func (c *Client) ExchangeDevice(ctx context.Context, code, instance string) (TokenPair, error) {
	var out TokenPair
	err := c.do(ctx, http.MethodPost, "/v1/device/token", "", map[string]string{"deviceCode": code, "clientInstance": instance}, &out)
	return out, err
}

func (c *Client) PollDevice(ctx context.Context, authorization DeviceAuthorization, instance string) (TokenPair, error) {
	interval := time.Duration(authorization.IntervalSeconds) * time.Second
	if interval < 250*time.Millisecond {
		interval = 2 * time.Second
	}
	for {
		pair, err := c.ExchangeDevice(ctx, authorization.DeviceCode, instance)
		if err == nil {
			return pair, nil
		}
		if !errors.Is(err, ErrAuthorizationPending) {
			return TokenPair{}, err
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return TokenPair{}, ctx.Err()
		case <-timer.C:
		}
	}
}

func (c *Client) Refresh(ctx context.Context, token, instance string) (TokenPair, error) {
	var out TokenPair
	err := c.do(ctx, http.MethodPost, "/v1/agent/token/refresh", "", map[string]string{"refreshToken": token, "clientInstance": instance}, &out)
	return out, err
}

func (c *Client) WhoAmI(ctx context.Context, token string) (Identity, error) {
	var out Identity
	err := c.do(ctx, http.MethodGet, "/v1/agent/whoami", token, nil, &out)
	return out, err
}

func (c *Client) Bootstrap(ctx context.Context, token string) (Bootstrap, error) {
	var out Bootstrap
	err := c.do(ctx, http.MethodGet, "/v1/agent/bootstrap", token, nil, &out)
	return out, err
}

func (c *Client) InspectSystem(ctx context.Context, token, workspace, system string) (json.RawMessage, error) {
	var out json.RawMessage
	err := c.do(ctx, http.MethodGet, "/v1/workspaces/"+url.PathEscape(workspace)+"/systems/"+url.PathEscape(system), token, nil, &out)
	return out, err
}

func (c *Client) DraftChange(ctx context.Context, token, workspace, system string, request ChangeRequest) (Change, error) {
	var out Change
	err := c.do(ctx, http.MethodPost, "/v1/workspaces/"+url.PathEscape(workspace)+"/systems/"+url.PathEscape(system)+"/changes", token, request, &out)
	return out, err
}

func (c *Client) InspectChange(ctx context.Context, token, workspace, system, change string) (Change, error) {
	var out Change
	err := c.do(ctx, http.MethodGet, "/v1/workspaces/"+url.PathEscape(workspace)+"/systems/"+url.PathEscape(system)+"/changes/"+url.PathEscape(change), token, nil, &out)
	return out, err
}

func (c *Client) ApplyUnderPolicy(ctx context.Context, token, workspace, system, change, digest string) (json.RawMessage, error) {
	var out json.RawMessage
	err := c.do(ctx, http.MethodPost, "/v1/workspaces/"+url.PathEscape(workspace)+"/systems/"+url.PathEscape(system)+"/changes/"+url.PathEscape(change)+"/apply-under-policy", token, map[string]string{"digest": digest}, &out)
	return out, err
}

func (c *Client) RequestApproval(ctx context.Context, token, workspace, system, change, digest string) (json.RawMessage, error) {
	var out json.RawMessage
	err := c.do(ctx, http.MethodPost, "/v1/workspaces/"+url.PathEscape(workspace)+"/systems/"+url.PathEscape(system)+"/changes/"+url.PathEscape(change)+"/approval-links", token, map[string]string{"digest": digest}, &out)
	return out, err
}

func (c *Client) MCP(ctx context.Context, token, method string, params any) (MCPResponse, error) {
	request := map[string]any{"jsonrpc": "2.0", "id": 1, "method": method}
	if params != nil {
		request["params"] = params
	}
	var out MCPResponse
	err := c.do(ctx, http.MethodPost, "/mcp", token, request, &out)
	return out, err
}

type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("Canter API returned %d: %s", e.Status, e.Message)
}

func (c *Client) do(ctx context.Context, method, path, token string, input, output any) error {
	var body io.Reader
	if input != nil {
		raw, err := json.Marshal(input)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	request, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return err
	}
	request.Header.Set("Accept", "application/json")
	if input != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := c.http.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 4<<20+1))
	if err != nil {
		return err
	}
	if len(raw) > 4<<20 {
		return errors.New("Canter API response exceeds 4MiB")
	}
	if response.StatusCode == http.StatusPreconditionRequired && method == http.MethodPost && path == "/v1/device/token" {
		return ErrAuthorizationPending
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		var envelope struct {
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		_ = json.Unmarshal(raw, &envelope)
		message := strings.TrimSpace(envelope.Error.Message)
		if message == "" || (token != "" && strings.Contains(message, token)) {
			message = http.StatusText(response.StatusCode)
		}
		return &APIError{Status: response.StatusCode, Message: message}
	}
	if output == nil || len(raw) == 0 {
		return nil
	}
	return json.Unmarshal(raw, output)
}
