package canter

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

type Sandbox struct {
	ID              string       `json:"id"`
	WorkspaceID     string       `json:"workspaceId"`
	Name            string       `json:"name"`
	Size            string       `json:"size"`
	Tier            string       `json:"tier"`
	Phase           string       `json:"phase"`
	Generation      int          `json:"generation"`
	DeleteRequested bool         `json:"deleteRequested"`
	Setup           SandboxSetup `json:"setup"`
}

type SandboxSetup struct {
	Status string `json:"status"`
}

type SandboxCreateInput struct {
	Name           string `json:"name"`
	Size           string `json:"size"`
	IdempotencyKey string `json:"idempotencyKey"`
	EnableIfNeeded bool   `json:"enableIfNeeded,omitempty"`
}

type SandboxJobInput struct {
	Command        string `json:"command"`
	IdempotencyKey string `json:"idempotencyKey"`
	Directory      string `json:"directory,omitempty"`
	TimeoutSeconds int    `json:"timeoutSeconds,omitempty"`
}

type SandboxJob struct {
	JobID        string `json:"jobId"`
	Status       string `json:"status"`
	ExitCode     *int   `json:"exitCode,omitempty"`
	Replayed     bool   `json:"replayed,omitempty"`
	LogTruncated bool   `json:"logTruncated,omitempty"`
}

type SandboxLogChunk struct {
	JobID        string `json:"jobId"`
	Stream       string `json:"stream"`
	Status       string `json:"status"`
	Data         []byte `json:"dataBase64"`
	Offset       int64  `json:"offset"`
	NextOffset   int64  `json:"nextOffset"`
	EOF          bool   `json:"eof"`
	LogTruncated bool   `json:"logTruncated"`
	ExitCode     *int   `json:"exitCode,omitempty"`
}

var (
	sandboxIDPattern = regexp.MustCompile(`^sbx_[A-Za-z0-9_-]{1,128}$`)
	jobIDPattern     = regexp.MustCompile(`^job_[A-Za-z0-9_-]{1,128}$`)
)

var sandboxPhases = map[string]bool{
	"queued": true, "provisioning": true, "waking": true, "ready": true,
	"sleeping": true, "asleep": true, "deleting": true, "deleted": true,
	"failed": true, "save_failed": true,
}

var sandboxJobStatuses = map[string]bool{
	"queued": true, "starting": true, "running": true, "completed": true,
	"failed": true, "cancelled": true, "timed_out": true, "interrupted": true, "unknown": true,
}

func validOperationKey(key string) bool {
	if len(key) < 8 || len(key) > 128 {
		return false
	}
	for _, r := range key {
		if r < 0x21 || r > 0x7e {
			return false
		}
	}
	return true
}

func checkSandboxID(id string) error {
	if !sandboxIDPattern.MatchString(id) {
		return errors.New("invalid Canter sandbox ID")
	}
	return nil
}

func checkSandboxJobID(id string) error {
	if !jobIDPattern.MatchString(id) {
		return errors.New("invalid Canter sandbox job ID")
	}
	return nil
}

func sandboxCollection(workspace string) (string, error) {
	if !workspaceID(workspace) {
		return "", errors.New("invalid Canter workspace ID")
	}
	return "/v1/workspaces/" + workspace + "/sandboxes", nil
}

func (c *Client) sandboxURL(workspace, id string) (string, error) {
	base, err := sandboxCollection(workspace)
	if err != nil {
		return "", err
	}
	if err := checkSandboxID(id); err != nil {
		return "", err
	}
	return base + "/" + id, nil
}

func validateSandboxReceipt(v Sandbox, workspace string, requireID string) error {
	if v.WorkspaceID != workspace {
		return errors.New("invalid Canter sandbox receipt workspace")
	}
	if err := checkSandboxID(v.ID); err != nil {
		return errors.New("invalid Canter sandbox receipt ID")
	}
	if requireID != "" && v.ID != requireID {
		return errors.New("Canter sandbox receipt ID does not match the request")
	}
	if strings.TrimSpace(v.Name) == "" || len(v.Name) > 80 || v.Size == "" || (v.Tier != "free" && v.Tier != "paid") || (v.Tier == "free") != (v.Size == "free-1x1") || !sandboxPhases[v.Phase] || v.Generation < 0 {
		return errors.New("invalid Canter sandbox receipt")
	}
	switch v.Setup.Status {
	case "", "pending", "running", "succeeded", "failed":
	default:
		return errors.New("invalid Canter sandbox setup receipt")
	}
	return nil
}

func validateSandboxJobReceipt(job SandboxJob, requireID string) error {
	if err := checkSandboxJobID(job.JobID); err != nil {
		return errors.New("invalid Canter job receipt ID")
	}
	if requireID != "" && job.JobID != requireID {
		return errors.New("Canter job receipt ID does not match the request")
	}
	if !sandboxJobStatuses[job.Status] {
		return errors.New("invalid Canter job receipt status")
	}
	return nil
}

// CreateSandbox creates one sandbox. The operation key is mandatory and is
// never retried automatically by this client.
func (c *Client) CreateSandbox(ctx context.Context, token, workspace string, in SandboxCreateInput) (Sandbox, error) {
	if err := checkBearer(token); err != nil {
		return Sandbox{}, err
	}
	if strings.TrimSpace(in.Name) == "" || strings.TrimSpace(in.Size) == "" {
		return Sandbox{}, errors.New("sandbox name and size are required")
	}
	if !validOperationKey(in.IdempotencyKey) {
		return Sandbox{}, errors.New("sandbox idempotency key must be 8-128 visible ASCII characters")
	}
	if in.EnableIfNeeded && in.Size != "free-1x1" {
		return Sandbox{}, errors.New("enableIfNeeded is only valid for a free-1x1 sandbox")
	}
	path, err := sandboxCollection(workspace)
	if err != nil {
		return Sandbox{}, err
	}
	var out Sandbox
	if err := c.do(ctx, http.MethodPost, path, token, in, &out); err != nil {
		return Sandbox{}, err
	}
	if err := validateSandboxReceipt(out, workspace, ""); err != nil {
		return Sandbox{}, err
	}
	if out.Name != strings.TrimSpace(in.Name) || out.Size != in.Size {
		return Sandbox{}, errors.New("Canter sandbox receipt does not match the request")
	}
	return out, nil
}

func (c *Client) GetSandbox(ctx context.Context, token, workspace, id string) (Sandbox, error) {
	if err := checkBearer(token); err != nil {
		return Sandbox{}, err
	}
	path, err := c.sandboxURL(workspace, id)
	if err != nil {
		return Sandbox{}, err
	}
	var out Sandbox
	if err := c.do(ctx, http.MethodGet, path, token, nil, &out); err != nil {
		return Sandbox{}, err
	}
	if err := validateSandboxReceipt(out, workspace, id); err != nil {
		return Sandbox{}, err
	}
	return out, nil
}

func sandboxReady(v Sandbox) bool {
	return v.Phase == "ready" && !v.DeleteRequested && (v.Setup.Status == "" || v.Setup.Status == "succeeded")
}

// WaitSandbox polls after the first receipt with a cancellable fixed delay.
// A 404 or deleteRequested flag is never proof of deletion.
func (c *Client) WaitSandbox(ctx context.Context, token, workspace, id, phase string) (Sandbox, error) {
	if phase != "ready" && phase != "asleep" && phase != "deleted" {
		return Sandbox{}, errors.New("sandbox wait phase must be ready, asleep, or deleted")
	}
	for {
		v, err := c.GetSandbox(ctx, token, workspace, id)
		if err != nil {
			return Sandbox{}, err
		}
		// The service retains deleteRequested on the final tombstone.
		if phase == "deleted" && v.Phase == phase {
			return v, nil
		}
		if phase != "deleted" && (v.DeleteRequested || v.Phase == "deleted" || v.Phase == "deleting" || v.Phase == "save_failed" || v.Phase == "failed") {
			return Sandbox{}, fmt.Errorf("sandbox reached phase %s while waiting for %s", v.Phase, phase)
		}
		if phase == "ready" && v.Setup.Status == "failed" {
			return Sandbox{}, errors.New("sandbox setup failed")
		}
		if (phase == "ready" && sandboxReady(v)) || (phase == "asleep" && v.Phase == phase) {
			return v, nil
		}
		if err := sandboxPollDelay(ctx, 250*time.Millisecond); err != nil {
			return Sandbox{}, err
		}
	}
}

func (c *Client) sandboxLifecycle(ctx context.Context, token, workspace, id, action, want string) error {
	if err := checkBearer(token); err != nil {
		return err
	}
	path, err := c.sandboxURL(workspace, id)
	if err != nil {
		return err
	}
	var out struct {
		Phase string `json:"phase"`
	}
	if err := c.do(ctx, http.MethodPost, path+"/"+action, token, map[string]any{}, &out); err != nil {
		return err
	}
	if out.Phase != want {
		return errors.New("invalid Canter sandbox lifecycle receipt")
	}
	return nil
}

func (c *Client) SleepSandbox(ctx context.Context, token, workspace, id string) error {
	return c.sandboxLifecycle(ctx, token, workspace, id, "sleep", "sleep")
}

func (c *Client) WakeSandbox(ctx context.Context, token, workspace, id string) error {
	return c.sandboxLifecycle(ctx, token, workspace, id, "wake", "wake")
}

func (c *Client) DeleteSandbox(ctx context.Context, token, workspace, id string) error {
	if err := checkBearer(token); err != nil {
		return err
	}
	path, err := c.sandboxURL(workspace, id)
	if err != nil {
		return err
	}
	var out struct {
		Deleting bool `json:"deleting"`
	}
	if err := c.do(ctx, http.MethodDelete, path, token, nil, &out); err != nil {
		return err
	}
	if !out.Deleting {
		return errors.New("invalid Canter sandbox delete receipt")
	}
	return nil
}

func validateSandboxJobInput(in SandboxJobInput) error {
	if strings.TrimSpace(in.Command) == "" || len(in.Command) > 64000 {
		return errors.New("sandbox command must be nonempty and at most 64000 bytes")
	}
	if !validOperationKey(in.IdempotencyKey) {
		return errors.New("sandbox job idempotency key must be 8-128 visible ASCII characters")
	}
	if in.TimeoutSeconds < 0 || in.TimeoutSeconds > 86400 {
		return errors.New("sandbox job timeoutSeconds must be 0-86400")
	}
	return nil
}

func (c *Client) StartSandboxJob(ctx context.Context, token, workspace, id string, in SandboxJobInput) (SandboxJob, error) {
	if err := checkBearer(token); err != nil {
		return SandboxJob{}, err
	}
	if err := validateSandboxJobInput(in); err != nil {
		return SandboxJob{}, err
	}
	path, err := c.sandboxURL(workspace, id)
	if err != nil {
		return SandboxJob{}, err
	}
	var out SandboxJob
	if err := c.do(ctx, http.MethodPost, path+"/jobs", token, in, &out); err != nil {
		var api *APIError
		if errors.As(err, &api) && strings.Contains(api.Message, in.Command) {
			return SandboxJob{}, &APIError{Status: api.Status, Message: http.StatusText(api.Status)}
		}
		return SandboxJob{}, err
	}
	if err := validateSandboxJobReceipt(out, ""); err != nil {
		return SandboxJob{}, err
	}
	return out, nil
}

func (c *Client) GetSandboxJob(ctx context.Context, token, workspace, id, jobID string) (SandboxJob, error) {
	if err := checkBearer(token); err != nil {
		return SandboxJob{}, err
	}
	if err := checkSandboxJobID(jobID); err != nil {
		return SandboxJob{}, err
	}
	path, err := c.sandboxURL(workspace, id)
	if err != nil {
		return SandboxJob{}, err
	}
	var out SandboxJob
	if err := c.do(ctx, http.MethodGet, path+"/jobs/"+url.PathEscape(jobID), token, nil, &out); err != nil {
		return SandboxJob{}, err
	}
	if err := validateSandboxJobReceipt(out, jobID); err != nil {
		return SandboxJob{}, err
	}
	return out, nil
}

// StopSandboxJob requests cancellation of one job owned by the caller's grant
// and validates the returned receipt without assuming the job has stopped.
func (c *Client) StopSandboxJob(ctx context.Context, token, workspace, id, jobID string) (SandboxJob, error) {
	if err := checkBearer(token); err != nil {
		return SandboxJob{}, err
	}
	if err := checkSandboxJobID(jobID); err != nil {
		return SandboxJob{}, err
	}
	path, err := c.sandboxURL(workspace, id)
	if err != nil {
		return SandboxJob{}, err
	}
	var out SandboxJob
	if err := c.do(ctx, http.MethodPost, path+"/jobs/"+url.PathEscape(jobID)+"/stop", token, map[string]any{}, &out); err != nil {
		return SandboxJob{}, err
	}
	if err := validateSandboxJobReceipt(out, jobID); err != nil {
		return SandboxJob{}, err
	}
	return out, nil
}

func validateSandboxLogChunk(raw []byte, jobID, stream string, offset int64) (SandboxLogChunk, error) {
	var presence map[string]json.RawMessage
	if err := json.Unmarshal(raw, &presence); err != nil {
		return SandboxLogChunk{}, errors.New("invalid Canter job log receipt")
	}
	for _, key := range []string{"jobId", "stream", "status", "dataBase64", "offset", "nextOffset", "eof", "logTruncated"} {
		// A queued job has no guest output yet; Go encodes its nil bytes as null.
		if value, ok := presence[key]; !ok || (key != "dataBase64" && bytes.Equal(value, []byte("null"))) {
			return SandboxLogChunk{}, errors.New("invalid Canter job log receipt")
		}
	}
	var encoded string
	if err := json.Unmarshal(presence["dataBase64"], &encoded); err != nil {
		return SandboxLogChunk{}, errors.New("invalid Canter job log encoding")
	}
	data, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || strings.ContainsAny(encoded, "\r\n") {
		return SandboxLogChunk{}, errors.New("invalid Canter job log encoding")
	}
	var chunk SandboxLogChunk
	if err := json.Unmarshal(raw, &chunk); err != nil {
		return SandboxLogChunk{}, errors.New("invalid Canter job log receipt")
	}
	chunk.Data = data
	if chunk.JobID != jobID || chunk.Stream != stream || chunk.Offset != offset || !sandboxJobStatuses[chunk.Status] ||
		chunk.NextOffset < offset || chunk.NextOffset-offset != int64(len(data)) || len(data) > 65536 ||
		(len(data) == 0 && !chunk.EOF) {
		return SandboxLogChunk{}, errors.New("invalid Canter job log receipt")
	}
	return chunk, nil
}

func (c *Client) SandboxJobLogs(ctx context.Context, token, workspace, id, jobID, stream string, offset int64) (SandboxLogChunk, error) {
	if err := checkBearer(token); err != nil {
		return SandboxLogChunk{}, err
	}
	if stream != "combined" && stream != "stdout" && stream != "stderr" {
		return SandboxLogChunk{}, errors.New("sandbox log stream must be stdout, stderr, or combined")
	}
	if offset < 0 {
		return SandboxLogChunk{}, errors.New("sandbox log offset must be nonnegative")
	}
	if err := checkSandboxJobID(jobID); err != nil {
		return SandboxLogChunk{}, err
	}
	path, err := c.sandboxURL(workspace, id)
	if err != nil {
		return SandboxLogChunk{}, err
	}
	path += "/jobs/" + url.PathEscape(jobID) + "/logs?stream=" + url.QueryEscape(stream) + "&offset=" + fmt.Sprintf("%d", offset)
	var raw json.RawMessage
	for attempt := 0; ; attempt++ {
		err = c.do(ctx, http.MethodGet, path, token, nil, &raw)
		if err == nil {
			return validateSandboxLogChunk(raw, jobID, stream, offset)
		}
		if attempt == 2 || !retryableSandboxLogGet(ctx, err) {
			return SandboxLogChunk{}, err
		}
		if err := sandboxPollDelay(ctx, 100*time.Millisecond<<attempt); err != nil {
			return SandboxLogChunk{}, err
		}
	}
}

func sandboxPollDelay(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func retryableSandboxLogGet(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() != nil {
		return false
	}
	var api *APIError
	if errors.As(err, &api) {
		return api.Status == http.StatusBadGateway || api.Status == http.StatusServiceUnavailable || api.Status == http.StatusGatewayTimeout
	}
	var transport *url.Error
	return errors.As(err, &transport) || errors.Is(err, io.ErrUnexpectedEOF)
}

func terminalSandboxJob(status string) bool {
	switch status {
	case "completed", "failed", "cancelled", "timed_out", "interrupted", "unknown":
		return true
	}
	return false
}

// FollowSandboxJob streams combined output at exact byte offsets. Only a
// transport failure or 502/503/504 GET is retried, at most twice, at the same
// offset. Writes are all-or-error; truncation and malformed receipts are fatal.
func (c *Client) FollowSandboxJob(ctx context.Context, token, workspace, id, jobID string, offset int64, dst io.Writer) (SandboxJob, error) {
	if dst == nil {
		return SandboxJob{}, errors.New("a sandbox log destination is required")
	}
	if offset < 0 {
		return SandboxJob{}, errors.New("sandbox log offset must be nonnegative")
	}
	for {
		chunk, err := c.SandboxJobLogs(ctx, token, workspace, id, jobID, "combined", offset)
		if err != nil {
			return SandboxJob{}, err
		}
		if chunk.LogTruncated {
			return SandboxJob{}, errors.New("sandbox job log was truncated")
		}
		if len(chunk.Data) > 0 {
			n, writeErr := dst.Write(chunk.Data)
			if writeErr != nil {
				return SandboxJob{}, writeErr
			}
			if n != len(chunk.Data) {
				return SandboxJob{}, io.ErrShortWrite
			}
		}
		offset = chunk.NextOffset
		if chunk.EOF && terminalSandboxJob(chunk.Status) {
			if chunk.Status == "completed" && chunk.ExitCode == nil {
				return SandboxJob{}, errors.New("sandbox job terminal receipt has no exit code")
			}
			return SandboxJob{JobID: chunk.JobID, Status: chunk.Status, ExitCode: chunk.ExitCode, LogTruncated: chunk.LogTruncated}, nil
		}
		if chunk.EOF {
			if err := sandboxPollDelay(ctx, 100*time.Millisecond); err != nil {
				return SandboxJob{}, err
			}
		}
	}
}
