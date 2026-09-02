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
