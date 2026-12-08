package sandboxexec

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClientExec(t *testing.T) {
	const key = "0123456789abcdef0123456789abcdef"
	var gotAuth, gotPath string
	var gotReq Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&gotReq)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Result{
			ExitCode:   0,
			Stdout:     "decoded-payload\n",
			DurationMS: 42,
		})
	}))
	defer srv.Close()

	client, err := New(srv.URL, key, "")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	res, err := client.Exec(t.Context(), Request{
		Cmd:            "base64 -d payload.b64",
		TimeoutSeconds: 15,
		Files:          map[string]string{"payload.b64": "ZGVjb2RlZC1wYXlsb2FkCg=="},
	})
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if gotPath != "/exec" || gotAuth != "Bearer "+key || gotReq.Cmd != "base64 -d payload.b64" {
		t.Fatalf("请求不符: path=%q auth=%q req=%+v", gotPath, gotAuth, gotReq)
	}
	if res.ExitCode != 0 || !strings.Contains(res.Stdout, "decoded-payload") {
		t.Fatalf("回执不符: %+v", res)
	}
}
