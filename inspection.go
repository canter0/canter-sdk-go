package canter

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
)

// AccountIdentity is the public account document returned by GET /v1/me.
// Personal API keys only; installation tokens are not accepted by the route.
type AccountIdentity struct {
	Account            Account            `json:"account"`
	Workspaces         []AccountWorkspace `json:"workspaces"`
	OnboardingComplete bool               `json:"onboardingComplete"`
}

type Account struct {
	ID        string          `json:"id"`
	Email     string          `json:"email"`
	CreatedAt time.Time       `json:"createdAt"`
	Profile   json.RawMessage `json:"profile,omitempty"`
}

type AccountWorkspace struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Revision       int64     `json:"revision"`
	Role           string    `json:"role,omitempty"`
	AgentAuthority Authority `json:"agentAuthority"`
}

// Me returns the caller's account identity (GET /v1/me).
func (c *Client) Me(ctx context.Context, token string) (AccountIdentity, error) {
	if err := checkBearer(token); err != nil {
		return AccountIdentity{}, err
	}
	var out AccountIdentity
	if err := c.do(ctx, http.MethodGet, "/v1/me", token, nil, &out); err != nil {
		return AccountIdentity{}, err
	}
	if out.Account.ID == "" {
		return AccountIdentity{}, errors.New("invalid Canter account identity receipt")
	}
	return out, nil
}

// ListSandboxes returns the raw workspace sandbox listing document, preserving
// fields this SDK version does not model.
func (c *Client) ListSandboxes(ctx context.Context, token, workspace string) (json.RawMessage, error) {
	if !workspaceID(workspace) {
		return nil, errors.New("invalid Canter workspace ID")
	}
	raw, err := c.getDocument(ctx, token, "/v1/workspaces/"+url.PathEscape(workspace)+"/sandboxes")
	if err != nil {
		return nil, err
	}
	// Receipt check only: the raw document, not this projection, is returned so
	// future listing fields survive decoding.
	var receipt struct {
		Sandboxes []struct {
			ID    string `json:"id"`
			Phase string `json:"phase"`
		} `json:"sandboxes"`
	}
	if err := json.Unmarshal(raw, &receipt); err != nil {
		return nil, errors.New("invalid Canter sandbox listing receipt")
	}
	if receipt.Sandboxes == nil {
		return nil, errors.New("invalid Canter sandbox listing receipt")
	}
	for _, row := range receipt.Sandboxes {
		if row.ID == "" || row.Phase == "" {
			return nil, errors.New("invalid Canter sandbox listing receipt")
		}
	}
	return raw, nil
}

// InspectCI returns the raw CI overview document for a workspace.
func (c *Client) InspectCI(ctx context.Context, token, workspace string) (json.RawMessage, error) {
	if err := checkPathSegment("workspace", workspace); err != nil {
		return nil, err
	}
	return c.getDocument(ctx, token, "/v1/workspaces/"+url.PathEscape(workspace)+"/ci")
}

// InspectCIJob returns the raw CI job detail document.
func (c *Client) InspectCIJob(ctx context.Context, token, workspace, job string) (json.RawMessage, error) {
	if err := checkPathSegment("workspace", workspace); err != nil {
		return nil, err
	}
	if err := checkPathSegment("CI job", job); err != nil {
		return nil, err
	}
	return c.getDocument(ctx, token, "/v1/workspaces/"+url.PathEscape(workspace)+"/ci/jobs/"+url.PathEscape(job))
}

// BootstrapDocument returns the raw agent bootstrap document. New top-level
// fields added by the service (for example tasks) pass through unfiltered.
func (c *Client) BootstrapDocument(ctx context.Context, token string) (json.RawMessage, error) {
	return c.getDocument(ctx, token, "/v1/agent/bootstrap")
}

func (c *Client) getDocument(ctx context.Context, token, path string) (json.RawMessage, error) {
	if err := checkBearer(token); err != nil {
		return nil, err
	}
	var raw json.RawMessage
	if err := c.do(ctx, http.MethodGet, path, token, nil, &raw); err != nil {
		return nil, err
	}
	if len(raw) == 0 || raw[0] != '{' {
		return nil, errors.New("expected a Canter JSON object")
	}
	return raw, nil
}

// checkBearer rejects empty and non-printable tokens with a fixed error that
// never echoes the credential.
func checkBearer(token string) error {
	if token == "" {
		return errors.New("a Canter access token is required")
	}
	for _, r := range token {
		if r < 0x21 || r > 0x7e {
			return errors.New("the Canter access token must be printable ASCII without whitespace")
		}
	}
	return nil
}

func workspaceID(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	for _, r := range value {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '_' && r != '-' {
			return false
		}
	}
	return true
}

// checkPathSegment rejects values that could alter the request path; legitimate
// names still pass through url.PathEscape.
func checkPathSegment(label, value string) error {
	if value == "" {
		return errors.New("a Canter " + label + " is required")
	}
	if value == "." || value == ".." || strings.ContainsAny(value, "/\\%") ||
		strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return errors.New("invalid Canter " + label)
	}
	return nil
}
