package canter

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// inspectionRecorder synchronizes handler-side request logging.
type inspectionRecorder struct {
	mu    sync.Mutex
	paths []string
}

func (r *inspectionRecorder) add(entry string) {
	r.mu.Lock()
	r.paths = append(r.paths, entry)
	r.mu.Unlock()
}

func (r *inspectionRecorder) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.paths...)
}

// inspectionServer records request paths and serves canned documents under a
// configured /api/canter-style prefix.
func inspectionServer(t *testing.T, token string, documents map[string]json.RawMessage) (*httptest.Server, *inspectionRecorder) {
	t.Helper()
	recorder := &inspectionRecorder{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorder.add(r.Method + " " + r.URL.EscapedPath())
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("unexpected inspection request")
			http.Error(w, `{"error":{"message":"denied"}}`, http.StatusForbidden)
			return
		}
		document, ok := documents[r.URL.EscapedPath()]
		if !ok {
			http.Error(w, `{"error":{"message":"not found"}}`, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(document)
	}))
	t.Cleanup(server.Close)
	return server, recorder
}

const inspectionPrefix = "/api/canter"

func inspectionClient(t *testing.T, server *httptest.Server) *Client {
	t.Helper()
	client, err := New(server.URL+inspectionPrefix, nil)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestMeDecodesAccountIdentity(t *testing.T) {
	documents := map[string]json.RawMessage{
		inspectionPrefix + "/v1/me": json.RawMessage(`{
			"account": {"id": "acc_1", "email": "dev@canter.test", "createdAt": "2026-12-01T00:00:00Z", "profile": {"tz": "UTC"}},
			"workspaces": [
				{"id": "wrk_1", "name": "builds", "revision": 3, "role": "admin",
					"agentAuthority": {"inspect": true, "draft": true, "applyMode": "human-approval-required"}},
				{"id": "wrk_2", "name": "sandbox", "revision": 1}
			],
			"onboardingComplete": true
		}`),
	}
	server, recorder := inspectionServer(t, "ca_test", documents)
	client := inspectionClient(t, server)
	identity, err := client.Me(context.Background(), "ca_test")
	if err != nil {
		t.Fatal(err)
	}
	if identity.Account.ID != "acc_1" || identity.Account.Email != "dev@canter.test" || !identity.OnboardingComplete {
		t.Fatalf("identity=%+v", identity)
	}
	var profile map[string]string
	if err := json.Unmarshal(identity.Account.Profile, &profile); err != nil || profile["tz"] != "UTC" {
		t.Fatalf("profile=%s err=%v", identity.Account.Profile, err)
	}
	if len(identity.Workspaces) != 2 || identity.Workspaces[0].ID != "wrk_1" || identity.Workspaces[0].Role != "admin" ||
		!identity.Workspaces[0].AgentAuthority.Inspect || identity.Workspaces[0].AgentAuthority.ApplyMode != "human-approval-required" ||
		identity.Workspaces[1].Revision != 1 {
		t.Fatalf("workspaces=%+v", identity.Workspaces)
	}
	if got := recorder.snapshot()[0]; got != "GET "+inspectionPrefix+"/v1/me" {
		t.Fatalf("request=%q", got)
	}
}

func TestMeRejectsMissingAccountID(t *testing.T) {
	documents := map[string]json.RawMessage{
		inspectionPrefix + "/v1/me": json.RawMessage(`{"account": {"email": "dev@canter.test"}, "workspaces": [], "onboardingComplete": false}`),
	}
	server, _ := inspectionServer(t, "ca_test", documents)
	client := inspectionClient(t, server)
	if _, err := client.Me(context.Background(), "ca_test"); err == nil {
		t.Fatal("missing account.id was accepted")
	}
}

func TestListSandboxesPreservesFutureFields(t *testing.T) {
	documents := map[string]json.RawMessage{
		inspectionPrefix + "/v1/workspaces/wrk_1/sandboxes": json.RawMessage(`{
			"sandboxes": [{"id": "sbx_1", "phase": "ready", "futureField": {"nested": [1, 2]}}],
			"enabled": true,
			"unseen": {"array": ["a", "b"]}
		}`),
	}
	server, recorder := inspectionServer(t, "ca_test", documents)
	client := inspectionClient(t, server)
	raw, err := client.ListSandboxes(context.Background(), "ca_test", "wrk_1")
	if err != nil {
		t.Fatal(err)
	}
	var roundTrip map[string]json.RawMessage
	if err := json.Unmarshal(raw, &roundTrip); err != nil {
		t.Fatal(err)
	}
	if _, ok := roundTrip["unseen"]; !ok {
		t.Fatalf("future field lost: %s", raw)
	}
	var envelope struct {
		Sandboxes []map[string]any `json:"sandboxes"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil || envelope.Sandboxes[0]["futureField"] == nil {
		t.Fatalf("row fields lost: %s err=%v", raw, err)
	}
	if got := recorder.snapshot()[0]; got != "GET "+inspectionPrefix+"/v1/workspaces/wrk_1/sandboxes" {
		t.Fatalf("request=%q", got)
	}
}

func TestListSandboxesRejectsInvalidReceipt(t *testing.T) {
	for _, body := range []string{`{"sandboxes": null}`, `{"sandboxes": [{"id": "", "phase": "ready"}]}`, `{"sandboxes": [{"id": "sbx_1"}]}`, `{"other": []}`} {
		documents := map[string]json.RawMessage{inspectionPrefix + "/v1/workspaces/wrk_1/sandboxes": json.RawMessage(body)}
		server, _ := inspectionServer(t, "ca_test", documents)
		client := inspectionClient(t, server)
		if _, err := client.ListSandboxes(context.Background(), "ca_test", "wrk_1"); err == nil {
			t.Fatalf("invalid listing accepted: %s", body)
		}
	}
}

func TestCIEndpointsExactPathsAndEscape(t *testing.T) {
	documents := map[string]json.RawMessage{
		inspectionPrefix + "/v1/workspaces/wrk-1_a/ci":              json.RawMessage(`{"enabled": true, "future": [1]}`),
		inspectionPrefix + "/v1/workspaces/wrk-1_a/ci/jobs/job%201": json.RawMessage(`{"job": {"id": "job 1"}, "rangeLogs": true}`),
		inspectionPrefix + "/v1/workspaces/wrk-1_a/ci/jobs/a..b":    json.RawMessage(`{"job": {"id": "a..b"}}`),
	}
	server, recorder := inspectionServer(t, "ca_test", documents)
	client := inspectionClient(t, server)
	raw, err := client.InspectCI(context.Background(), "ca_test", "wrk-1_a")
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != `{"enabled": true, "future": [1]}` {
		t.Fatalf("raw=%s", raw)
	}
	raw, err = client.InspectCIJob(context.Background(), "ca_test", "wrk-1_a", "job 1")
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != `{"job": {"id": "job 1"}, "rangeLogs": true}` {
		t.Fatalf("raw=%s", raw)
	}
	// A name containing ".." but not equal to a traversal segment is valid.
	if _, err = client.InspectCIJob(context.Background(), "ca_test", "wrk-1_a", "a..b"); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"GET " + inspectionPrefix + "/v1/workspaces/wrk-1_a/ci",
		"GET " + inspectionPrefix + "/v1/workspaces/wrk-1_a/ci/jobs/job%201",
		"GET " + inspectionPrefix + "/v1/workspaces/wrk-1_a/ci/jobs/a..b",
	}
	got := recorder.snapshot()
	if len(got) != len(want) {
		t.Fatalf("paths=%v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("paths=%v", got)
		}
	}
}

func TestInspectionRejectsInvalidInputsWithoutNetwork(t *testing.T) {
	called := false
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	defer server.Close()
	client := inspectionClient(t, server)
	ctx := context.Background()

	for _, workspace := range []string{"", "a/b", "a\\b", "a%b", "a b", "..", "a..b", string(rune(0))} {
		if _, err := client.ListSandboxes(ctx, "ca_test", workspace); err == nil {
			t.Fatalf("sandbox workspace %q accepted", workspace)
		}
	}
	for _, segment := range []string{"", ".", "..", "a/b", "a\\b", "a%b", "a\nb", "a\u0085b"} {
		if _, err := client.InspectCI(ctx, "ca_test", segment); err == nil {
			t.Fatalf("CI workspace %q accepted", segment)
		}
		if _, err := client.InspectCIJob(ctx, "ca_test", "wrk_1", segment); err == nil {
			t.Fatalf("CI job %q accepted", segment)
		}
	}
	for _, token := range []string{"", "tok en", "tok\nen", "tok\ten", "t\u00f6k", string(rune(0x7f)) + "x"} {
		if _, err := client.BootstrapDocument(ctx, token); err == nil {
			t.Fatalf("token %q accepted", token)
		}
		if _, err := client.Me(ctx, token); err == nil {
			t.Fatalf("token %q accepted", token)
		}
	}
	if called {
		t.Fatal("invalid input reached the network")
	}
}

func TestInspectionErrors(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case inspectionPrefix + "/v1/workspaces/forbidden/ci":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"message":"denied"}}`))
		case inspectionPrefix + "/v1/workspaces/pending/ci":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusPreconditionRequired)
			_, _ = w.Write([]byte(`{"error":{"message":"authorization pending"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	client := inspectionClient(t, server)
	ctx := context.Background()

	err := func() error {
		_, err := client.InspectCI(ctx, "ca_test", "forbidden")
		return err
	}()
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusForbidden {
		t.Fatalf("403 mapped to %v", err)
	}

	// 428 on a resource endpoint is an APIError, not ErrAuthorizationPending.
	err = func() error {
		_, err := client.InspectCI(ctx, "ca_test", "pending")
		return err
	}()
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusPreconditionRequired || errors.Is(err, ErrAuthorizationPending) {
		t.Fatalf("428 mapped to %v", err)
	}

	// A non-object success document is rejected.
	documents := map[string]json.RawMessage{
		inspectionPrefix + "/v1/workspaces/wrk_1/ci": json.RawMessage(`[1,2]`),
		inspectionPrefix + "/v1/agent/bootstrap":     json.RawMessage(`null`),
	}
	rawServer, _ := inspectionServer(t, "ca_test", documents)
	rawClient := inspectionClient(t, rawServer)
	if _, err := rawClient.InspectCI(ctx, "ca_test", "wrk_1"); err == nil {
		t.Fatal("array document accepted")
	}
	if _, err := rawClient.BootstrapDocument(ctx, "ca_test"); err == nil {
		t.Fatal("null document accepted")
	}
}

func TestInspectionBoundedResponse(t *testing.T) {
	oversized := strings.Repeat("x", 4<<20)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"pad":"` + oversized + `"}`))
	}))
	defer server.Close()
	client := inspectionClient(t, server)
	if _, err := client.BootstrapDocument(context.Background(), "ca_test"); err == nil {
		t.Fatal("oversized response accepted")
	}
}

func TestInspectionRedirectNeverFollowed(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("credential-bearing redirect was followed")
		http.Error(w, "followed", http.StatusInternalServerError)
	}))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Redirect(w, &http.Request{}, target.URL, http.StatusTemporaryRedirect)
	}))
	defer source.Close()
	client, err := New(source.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.BootstrapDocument(context.Background(), "ca_test"); err == nil {
		t.Fatal("redirect response was accepted")
	}
}

func TestErrorNeverEchoesBearer(t *testing.T) {
	const token = "ca_secret_token"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":{"message":"denied for ` + token + `"}}`))
	}))
	defer server.Close()
	client := inspectionClient(t, server)
	_, err := client.BootstrapDocument(context.Background(), token)
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusForbidden {
		t.Fatalf("403 mapped to %v", err)
	}
	if strings.Contains(err.Error(), token) {
		t.Fatalf("error leaked the bearer: %v", err)
	}
}

func TestBootstrapDocumentPreservesUnknownFields(t *testing.T) {
	documents := map[string]json.RawMessage{
		inspectionPrefix + "/v1/agent/bootstrap": json.RawMessage(`{
			"protocolVersion": "1",
			"changes": [{"id": "chg_1"}],
			"changesHasMore": true,
			"changesNextCursor": "cur_1",
			"tasks": [{"id": "tsk_1"}],
			"futureEnvelope": {"x": true}
		}`),
	}
	server, _ := inspectionServer(t, "ca_test", documents)
	client := inspectionClient(t, server)
	raw, err := client.BootstrapDocument(context.Background(), "ca_test")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"changes", "changesNextCursor", "tasks", "futureEnvelope"} {
		if _, ok := doc[field]; !ok {
			t.Fatalf("field %q lost: %s", field, raw)
		}
	}
}
