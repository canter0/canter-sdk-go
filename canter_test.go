package canter

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClientRefusesCredentialRedirect(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("credential-bearing redirect was followed")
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
	if _, err := client.WhoAmI(context.Background(), "ca_secret"); err == nil {
		t.Fatal("redirect response was accepted")
	}
}

func TestMCPUsesAuthenticatedJSONRPC(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" || r.Header.Get("Authorization") != "Bearer ca_test" {
			t.Fatalf("unexpected request path=%q authorization=%q", r.URL.Path, r.Header.Get("Authorization"))
		}
		var request map[string]any
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request["method"] != "tools/list" {
			t.Fatalf("request=%#v err=%v", request, err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`))
	}))
	defer server.Close()
	client, err := New(server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.MCP(context.Background(), "ca_test", "tools/list", nil)
	if err != nil || len(response.Result) == 0 {
		t.Fatalf("response=%#v err=%v", response, err)
	}
}

func TestReleaseRequestWireShape(t *testing.T) {
	const digest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	staged := ChangeRequest{
		APIVersion: "canter.dev/v1alpha1",
		Kind:       "Change",
		Metadata:   ChangeMetadata{Name: "deploy"},
		Spec: ChangeRequestSpec{
			System:  "api",
			Summary: "ship staged artifact",
			Release: &ReleaseRequest{
				ArtifactSHA256: digest,
				Command:        []string{"./serve"},
				HealthPath:     "/healthz",
				PublicPort:     8080,
			},
			Verification: VerificationRequest{Method: "GET", Path: "/healthz", ExpectedStatus: 200},
		},
	}
	raw, err := json.Marshal(staged)
	if err != nil {
		t.Fatal(err)
	}
	var encoded map[string]any
	if err := json.Unmarshal(raw, &encoded); err != nil {
		t.Fatal(err)
	}
	release, ok := encoded["spec"].(map[string]any)["release"].(map[string]any)
	if !ok {
		t.Fatalf("missing release object in %s", raw)
	}
	if _, present := release["artifact"]; present {
		t.Fatalf("staged-only release encoded a legacy artifact: %s", raw)
	}
	if release["artifactSha256"] != digest {
		t.Fatalf("artifactSha256 missing from %s", raw)
	}

	legacy := ReleaseRequest{Artifact: "art_123", Command: []string{"./serve"}, HealthPath: "/healthz", PublicPort: 8080}
	raw, err = json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	var legacyEncoded map[string]any
	if err := json.Unmarshal(raw, &legacyEncoded); err != nil {
		t.Fatal(err)
	}
	if legacyEncoded["artifact"] != "art_123" {
		t.Fatalf("legacy artifact no longer encodes: %s", raw)
	}
}

func TestBootstrapDecodesChangesAndCursors(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/agent/bootstrap" || r.Header.Get("Authorization") != "Bearer ca_test" {
			t.Error("unexpected bootstrap request")
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"protocolVersion": "1",
			"installation": {"id": "ins_1", "workspaceId": "wrk_1", "name": "n", "harness": "codex",
				"authority": {"inspect": true, "draft": true, "applyMode": "human-approval-required"},
				"createdAt": "2026-12-01T00:00:00Z"},
			"session": {"id": "ses_1", "installationId": "ins_1",
				"createdAt": "2026-12-01T00:00:00Z", "lastSeenAt": "2026-12-01T00:00:00Z", "expiresAt": "2026-12-02T00:00:00Z"},
			"workspace": {"id": "wrk_1"},
			"systems": [{"id": "sys_1"}],
			"changes": [{"id": "chg_1"}, {"id": "chg_2"}],
			"changesHasMore": true,
			"changesNextCursor": "cur_changes",
			"pendingChanges": [{"id": "chg_3"}],
			"pendingChangesHasMore": true,
			"pendingChangesNextCursor": "cur_pending",
			"initialDeployments": [{"id": "dep_1"}],
			"initialDeploymentsHasMore": true,
			"initialDeploymentsNextCursor": "cur_deploys",
			"capabilities": {"changes": true},
			"incidents": []
		}`))
	}))
	defer server.Close()
	client, err := New(server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	bootstrap, err := client.Bootstrap(context.Background(), "ca_test")
	if err != nil {
		t.Fatal(err)
	}
	if len(bootstrap.Changes) != 2 || !bootstrap.ChangesHasMore || bootstrap.ChangesNextCursor != "cur_changes" {
		t.Fatalf("changes window did not decode: %+v", bootstrap)
	}
	if len(bootstrap.PendingChanges) != 1 || !bootstrap.PendingChangesHasMore || bootstrap.PendingChangesNextCursor != "cur_pending" {
		t.Fatalf("pendingChanges window did not decode: %+v", bootstrap)
	}
	if len(bootstrap.InitialDeployments) != 1 || !bootstrap.InitialDeploymentsHasMore || bootstrap.InitialDeploymentsCursor != "cur_deploys" {
		t.Fatalf("initialDeployments window did not decode: %+v", bootstrap)
	}
}
