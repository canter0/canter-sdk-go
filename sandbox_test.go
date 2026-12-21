package canter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const sandboxPath = "/api/canter/v1/workspaces/wrk_a/sandboxes/sbx_a"

func sandboxServer(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test" || !strings.HasPrefix(r.URL.Path, "/api/canter/v1/workspaces/wrk_a/sandboxes") {
			t.Errorf("unexpected sandbox request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		handler(w, r)
	}))
	t.Cleanup(server.Close)
	c, err := New(server.URL+"/api/canter", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSandboxWaitsForSetupAndTombstone(t *testing.T) {
	var reads atomic.Int32
	c := sandboxServer(t, func(w http.ResponseWriter, r *http.Request) {
		out := Sandbox{ID: "sbx_a", WorkspaceID: "wrk_a", Size: "free-1x1", Tier: "free", Name: "dev", Phase: "ready", Generation: 1}
		switch r.Method + " " + r.URL.Path {
		case "POST /api/canter/v1/workspaces/wrk_a/sandboxes":
			var in SandboxCreateInput
			if json.NewDecoder(r.Body).Decode(&in) != nil || !in.EnableIfNeeded || in.IdempotencyKey != "create-001" {
				t.Error("missing free creation or operation key")
			}
			out.Phase = "queued"
			w.WriteHeader(202)
		case "GET " + sandboxPath:
			switch reads.Add(1) {
			case 1:
				out.Setup.Status = "running"
			case 2:
				out.Setup.Status = "succeeded"
			case 3:
				out.Phase, out.DeleteRequested = "deleting", true
			case 4:
				out.Phase, out.DeleteRequested = "deleted", true
			default:
				w.WriteHeader(404)
				return
			}
		case "DELETE " + sandboxPath:
			io.WriteString(w, `{"deleting":true}`)
			return
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
		}
		json.NewEncoder(w).Encode(out)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	v, err := c.CreateSandbox(ctx, "test", "wrk_a", SandboxCreateInput{Name: "dev", Size: "free-1x1", IdempotencyKey: "create-001", EnableIfNeeded: true})
	if err != nil || v.Phase != "queued" {
		t.Fatalf("admission: %+v %v", v, err)
	}
	if ready, err := c.WaitSandbox(ctx, "test", "wrk_a", v.ID, "ready"); err != nil || ready.Setup.Status != "succeeded" {
		t.Fatalf("ready: %+v %v", ready, err)
	}
	if err := c.DeleteSandbox(ctx, "test", "wrk_a", v.ID); err != nil {
		t.Fatal(err)
	}
	if deleted, err := c.WaitSandbox(ctx, "test", "wrk_a", v.ID, "deleted"); err != nil || deleted.Phase != "deleted" {
		t.Fatalf("deleted: %+v %v", deleted, err)
	}
	if _, err := c.WaitSandbox(ctx, "test", "wrk_a", v.ID, "deleted"); err == nil {
		t.Fatal("404 was treated as a deletion receipt")
	}
}

func TestSandboxFollowResumesExactBytes(t *testing.T) {
	offsets := []string{"5", "5", "7", "7"}
	var n atomic.Int32
	c := sandboxServer(t, func(w http.ResponseWriter, r *http.Request) {
		i := int(n.Add(1)) - 1
		if i >= len(offsets) || r.Method != "GET" || r.URL.Path != sandboxPath+"/jobs/job_a/logs" || r.URL.Query().Get("stream") != "combined" || r.URL.Query().Get("offset") != offsets[i] {
			t.Errorf("unexpected request %d %s", i, r.URL)
			w.WriteHeader(400)
			return
		}
		chunk := SandboxLogChunk{JobID: "job_a", Stream: "combined", Status: "queued", Offset: 5, NextOffset: 5, EOF: true}
		switch i {
		case 1:
			chunk.Data, chunk.NextOffset, chunk.EOF, chunk.Status = []byte{255, 0}, 7, false, "running"
		case 2:
			w.WriteHeader(503)
			return
		case 3:
			chunk.Data, chunk.Offset, chunk.NextOffset, chunk.Status, chunk.ExitCode = []byte("ok"), 7, 9, "completed", new(int)
		}
		json.NewEncoder(w).Encode(chunk)
	})
	var output bytes.Buffer
	job, err := c.FollowSandboxJob(context.Background(), "test", "wrk_a", "sbx_a", "job_a", 5, &output)
	if err != nil || job.Status != "completed" || n.Load() != 4 || !bytes.Equal(output.Bytes(), []byte{255, 0, 'o', 'k'}) {
		t.Fatalf("job=%+v err=%v output=%x", job, err, output.Bytes())
	}
}

func TestSandboxFollowFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name, raw     string
		status, calls int32
	}{
		{"truncated", `{"jobId":"job_a","status":"completed","exitCode":0,"stream":"combined","dataBase64":"YQ==","offset":0,"nextOffset":1,"eof":true,"logTruncated":true}`, 200, 1},
		{"inconsistent", `{"jobId":"job_a","status":"completed","exitCode":0,"stream":"combined","dataBase64":"YQ==","offset":0,"nextOffset":2,"eof":true,"logTruncated":false}`, 200, 1},
		{"missing exit", `{"jobId":"job_a","status":"completed","stream":"combined","dataBase64":"","offset":0,"nextOffset":0,"eof":true,"logTruncated":false}`, 200, 1},
		{"denied", "", 403, 1}, {"unavailable", "", 502, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var n atomic.Int32
			c := sandboxServer(t, func(w http.ResponseWriter, r *http.Request) {
				n.Add(1)
				w.WriteHeader(int(tc.status))
				io.WriteString(w, tc.raw)
			})
			var output bytes.Buffer
			_, err := c.FollowSandboxJob(context.Background(), "test", "wrk_a", "sbx_a", "job_a", 0, &output)
			if err == nil || n.Load() != tc.calls || output.Len() != 0 {
				t.Fatalf("error=%v requests=%d bytes=%d", err, n.Load(), output.Len())
			}
		})
	}
}

func TestSandboxNoMutationRetryOrRedirect(t *testing.T) {
	for _, status := range []int{307, 503} {
		var n atomic.Int32
		c := sandboxServer(t, func(w http.ResponseWriter, r *http.Request) {
			n.Add(1)
			if r.Method != "POST" || r.URL.Path != sandboxPath+"/jobs" {
				t.Error("job submitted to wrong route")
			}
			var in SandboxJobInput
			if json.NewDecoder(r.Body).Decode(&in) != nil || in.IdempotencyKey != "operation-001" {
				t.Error("lost operation key")
			}
			w.Header().Set("Location", sandboxPath)
			w.WriteHeader(status)
			fmt.Fprint(w, `{"error":{"message":"private-command"}}`)
		})
		_, err := c.StartSandboxJob(context.Background(), "test", "wrk_a", "sbx_a", SandboxJobInput{Command: "private-command", IdempotencyKey: "operation-001"})
		if err == nil || strings.Contains(err.Error(), "private-command") || n.Load() != 1 {
			t.Fatalf("unexpected status %d, requests %d", status, n.Load())
		}
	}
}

func TestSandboxInputsAndCancellation(t *testing.T) {
	for _, suffix := range []string{"?", "#", "/a/../b", "/a%2fb", "/a//b", "/a\\b"} {
		if _, err := New("https://canter.test"+suffix, nil); err == nil {
			t.Errorf("accepted ambiguous prefix %q", suffix)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var n atomic.Int32
	c := sandboxServer(t, func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		cancel()
	})
	for _, id := range []string{"", "..", "sbx_x/../../billing", "sbx_x%2fy", "sbx_x?query", "sbx_x\n"} {
		if err := c.DeleteSandbox(ctx, "test", "wrk_a", id); err == nil {
			t.Fatalf("accepted %q", id)
		}
	}
	if _, err := c.StartSandboxJob(ctx, "test", "wrk_a", "sbx_a", SandboxJobInput{Command: "cmd", IdempotencyKey: "space key"}); err == nil || n.Load() != 0 {
		t.Fatal("invalid input sent")
	}
	if _, err := c.WaitSandbox(ctx, "test", "wrk_a", "sbx_a", "ready"); !errors.Is(err, context.Canceled) || n.Load() != 1 {
		t.Fatalf("cancel: %v calls %d", err, n.Load())
	}
}
