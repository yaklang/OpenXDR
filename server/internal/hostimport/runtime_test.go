package hostimport

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"openxdr/server/internal/airuntime"
)

func TestAnalyzeDocumentWithRuntimeMultimodal(t *testing.T) {
	var sawImage atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), `"image_url"`) {
			sawImage.Store(true)
		}
		args, _ := json.Marshal(map[string]any{
			"incomplete": false,
			"hosts": []map[string]any{{
				"hostname": "db-01",
				"address":  "10.0.1.20",
				"os":       "ubuntu 24.04",
				"port":     22,
				"username": "ops",
				"password": "s3cr3t-value",
				"lines":    []int{1},
				"images":   []int{1},
			}},
		})
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		c1, _ := json.Marshal(map[string]any{
			"id":     "c1",
			"object": "chat.completion.chunk",
			"choices": []map[string]any{{
				"index": 0,
				"delta": map[string]any{
					"role": "assistant",
					"tool_calls": []map[string]any{{
						"index":    0,
						"id":       "call_1",
						"type":     "function",
						"function": map[string]any{"name": "submit_turn_output", "arguments": string(args)},
					}},
				},
			}},
		})
		c2, _ := json.Marshal(map[string]any{
			"id":      "c1",
			"object":  "chat.completion.chunk",
			"choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": "tool_calls"}},
			"usage":   map[string]any{"prompt_tokens": 120, "completion_tokens": 40},
		})
		_, _ = fmt.Fprintf(w, "data: %s\n\ndata: %s\n\ndata: [DONE]\n\n", c1, c2)
	}))
	defer srv.Close()

	rt, err := airuntime.New(airuntime.Options{
		DataDir: t.TempDir(),
		Config: func(context.Context) airuntime.Config {
			return airuntime.Config{BaseURL: srv.URL, Model: "text-m"}
		},
		ExtraModels: func(context.Context) []airuntime.ExtraModel {
			return []airuntime.ExtraModel{{ModelID: "vision-m"}}
		},
	})
	if err != nil {
		t.Fatalf("airuntime.New: %v", err)
	}
	defer func() { _ = rt.Close(context.Background()) }()

	rawKey := make([]byte, 32)
	_, _ = rand.Read(rawKey)
	vault, err := NewVault(base64.StdEncoding.EncodeToString(rawKey))
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	var pngBuf bytes.Buffer
	_ = png.Encode(&pngBuf, image.NewRGBA(image.Rect(0, 0, 1, 1)))
	dataURL := "data:image/png;base64," + base64.StdEncoding.EncodeToString(pngBuf.Bytes())

	svc := &Service{Runtime: rt, VisionModel: "vision-m", Vault: vault}
	analysis, err := svc.AnalyzeDocument(t.Context(), Document{
		Text:   "db-01 10.0.1.20 ubuntu 24.04 ops s3cr3t-value",
		Images: []DocumentImage{{Name: "rack.png", DataURL: dataURL}},
	}, "admin", "group-1")
	if err != nil {
		t.Fatalf("AnalyzeDocument failed: %v", err)
	}
	if !sawImage.Load() {
		t.Fatal("expected multimodal image_url forwarded to model")
	}
	if len(analysis.Hosts) != 1 || analysis.Hosts[0].Hostname != "db-01" || analysis.Hosts[0].CredentialToken == "" {
		t.Fatalf("unexpected analysis result: %+v", analysis.Hosts)
	}
}
