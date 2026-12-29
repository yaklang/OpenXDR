//go:build integration

package api

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"openxdr/server/internal/aiconf"
	"openxdr/server/internal/hostimport"
	"openxdr/server/internal/notify"
	"openxdr/server/internal/testdb"
)

func TestAISettingsCustomHeaders(t *testing.T) {
	ctx, db := testdb.New(t)
	vault, err := hostimport.NewVault(base64.StdEncoding.EncodeToString([]byte(strings.Repeat("h", 32))))
	if err != nil {
		t.Fatal(err)
	}
	backup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" || r.Header.Get("Authorization") != "Bearer backup-key" ||
			r.Header.Get("X-Backup") != "backup-secret-5678" {
			http.Error(w, "bad backup headers", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(`{"data":[{"id":"backup-model"}]}`))
	}))
	defer backup.Close()

	store := &aiconf.Store{DB: db, Vault: vault, Default: aiconf.Config{BaseURL: "http://unused/v1", APIKey: "env-key", Model: "env-model"}}
	settings := &notify.Settings{DB: db}
	ts := httptest.NewServer(Settings(db, settings, &notify.Webhook{Settings: settings}, store, nil))
	defer ts.Close()
	do := func(method, path, body string) (*http.Response, map[string]any, string) {
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		return resp, out, string(raw)
	}

	body := `{"headers":[{"name":"X-Tenant","value":"tenant-secret-1234"}],"providers":[{"id":"backup","name":"备用","baseUrl":"` + backup.URL +
		`/v1","apiKey":"backup-key","model":"backup-model","enabled":true,"headers":[{"name":"X-Backup","value":"backup-secret-5678"}]}]}`
	resp, view, raw := do("PUT", "/api/settings/ai", body)
	if resp.StatusCode != 200 {
		t.Fatalf("保存请求头失败: %d %s", resp.StatusCode, raw)
	}
	if strings.Contains(raw, "tenant-secret-1234") || strings.Contains(raw, "backup-secret-5678") {
		t.Fatalf("视图不应回显请求头值: %s", raw)
	}
	headers, _ := view["headers"].([]any)
	if len(headers) != 1 || headers[0].(map[string]any)["name"] != "X-Tenant" || headers[0].(map[string]any)["hint"] != "1234" {
		t.Fatalf("主服务请求头视图不对: %v", view["headers"])
	}
	row, _ := db.Setting.Get(ctx, "ai")
	if strings.Contains(string(row.Value), "tenant-secret-1234") || strings.Contains(string(row.Value), "backup-secret-5678") {
		t.Fatal("请求头值不应明文入库")
	}

	// 模型列表：备用服务使用自己的请求头
	resp, result, raw := do("POST", "/api/settings/ai/models", `{"providerId":"backup"}`)
	if resp.StatusCode != 200 || !strings.Contains(raw, `"backup-model"`) {
		t.Fatalf("备用服务模型列表未携带请求头: %d %s", resp.StatusCode, raw)
	}
	_ = result

	// 测试连接：使用未保存的主服务请求头（chat-completions 直连路径）
	llm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" || r.Header.Get("X-Unsaved") != "unsaved-secret" ||
			r.Header.Get("Authorization") != "Bearer env-key" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"OK"}}]}`))
	}))
	defer llm.Close()
	resp, out, raw := do("POST", "/api/settings/ai/test", `{"target":"model","baseUrl":"`+llm.URL+`/v1","model":"try-model","headers":[{"name":"X-Unsaved","value":"unsaved-secret"}]}`)
	if resp.StatusCode != 200 || out["reply"] != "OK" {
		t.Fatalf("测试连接未发送请求头: %d %s", resp.StatusCode, raw)
	}

	// 换服务地址未重新填写请求头：400
	resp, _, raw = do("PUT", "/api/settings/ai", `{"baseUrl":"http://other/v1","headers":[{"name":"X-Tenant"}]}`)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(raw, "请求头") {
		t.Fatalf("换地址沿用旧请求头应返回 400: %d %s", resp.StatusCode, raw)
	}
	// 无 Vault 保存请求头新值：400
	noVault := &aiconf.Store{DB: db, Default: aiconf.Config{BaseURL: "http://unused/v1"}}
	ts2 := httptest.NewServer(Settings(db, settings, &notify.Webhook{Settings: settings}, noVault, nil))
	defer ts2.Close()
	req, _ := http.NewRequest("PUT", ts2.URL+"/api/settings/ai", strings.NewReader(`{"headers":[{"name":"X-New","value":"v"}]}`))
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("无 Vault 保存请求头应返回 400: %d", resp.StatusCode)
	}
}
