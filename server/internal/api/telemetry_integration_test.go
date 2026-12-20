//go:build integration

package api

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"

	"openxdr/server/ent"
	"openxdr/server/internal/aiconf"
	"openxdr/server/internal/containment"
	"openxdr/server/internal/hostimport"
	"openxdr/server/internal/notify"
	"openxdr/server/internal/sigma"
	"openxdr/server/internal/telemetry/payload"
	"openxdr/server/internal/telemetry/upload"
	"openxdr/server/internal/testdb"
)

// 匿名遥测 API：默认关闭；PUT 开启/改层/关闭分别落对应审计动作；非法层、无 Vault 返回 400；
// 预览不落库；撤销后 installId 变化且 saltVersion 递增；未开启时 upload-now 返回 400。
func TestTelemetrySettings(t *testing.T) {
	ctx, client := testdb.New(t)
	sqlDB, err := sql.Open("pgx", os.Getenv("INTEGRATION_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sqlDB.Close() })
	if err := upload.EnsureSchema(ctx, sqlDB); err != nil {
		t.Fatal(err)
	}
	vault, err := hostimport.NewVault("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	if err != nil {
		t.Fatal(err)
	}

	serve := func(store *upload.Store, svc *upload.Service) func(method, path, body string) (*http.Response, map[string]any) {
		ts := httptest.NewServer(Telemetry(client, store, svc))
		t.Cleanup(ts.Close)
		return func(method, path, body string) (*http.Response, map[string]any) {
			req, _ := http.NewRequest(method, ts.URL+path, bytes.NewBufferString(body))
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			raw, _ := io.ReadAll(resp.Body)
			resp.Body = io.NopCloser(bytes.NewReader(raw))
			var out map[string]any
			_ = json.Unmarshal(raw, &out)
			return resp, out
		}
	}
	sources := upload.Sources{
		Version: "v0.7.0", Build: "release", GoVersion: "go1.26", OS: "linux", Arch: "amd64",
		Deployment:        payload.Deployment{Mode: "standalone", QueueShards: 32},
		AIConfig:          func() aiconf.Config { return aiconf.Config{} },
		Rules:             sigma.LoadDir(t.TempDir()),
		NotifyTarget:      func(context.Context) notify.Target { return notify.Target{} },
		RetentionDays:     func() int { return 30 },
		Selfwatch:         true,
		ContainmentStatus: func(context.Context) (containment.Status, error) { return containment.Status{}, nil },
		DecoyEnabled:      func(context.Context) bool { return false },
	}

	// 无 Vault：GET 显示 vaultAvailable=false；PUT 开启返回 400
	noVaultStore := upload.NewStore(client, nil, "http://127.0.0.1:1/v1/batches", false)
	noVaultSvc := upload.NewService(noVaultStore, sqlDB, sources)
	do := serve(noVaultStore, noVaultSvc)
	if resp, v := do("GET", "/api/settings/telemetry", ""); resp.StatusCode != 200 || v["enabled"] != false || v["vaultAvailable"] != false {
		t.Fatalf("默认应关闭且无 Vault: %d %v", resp.StatusCode, v)
	}
	if resp, _ := do("PUT", "/api/settings/telemetry", `{"enabled":true,"tiers":["profile"]}`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("无 Vault 开启应 400，得到 %d", resp.StatusCode)
	}

	// 有 Vault
	store := upload.NewStore(client, vault, "http://127.0.0.1:1/v1/batches", false)
	svc := upload.NewService(store, sqlDB, sources)
	do = serve(store, svc)

	if resp, v := do("GET", "/api/settings/telemetry", ""); resp.StatusCode != 200 || v["enabled"] != false || v["vaultAvailable"] != true {
		t.Fatalf("默认应关闭且可用: %d %v", resp.StatusCode, v)
	}
	if resp, _ := do("PUT", "/api/settings/telemetry", `{`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("非法 JSON 应 400，得到 %d", resp.StatusCode)
	}
	if resp, _ := do("PUT", "/api/settings/telemetry", `{"enabled":true,"tiers":["bogus"]}`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("非法层应 400，得到 %d", resp.StatusCode)
	}
	if resp, _ := do("PUT", "/api/settings/telemetry", `{"enabled":true,"tiers":["profile"],"endpoint":"ftp://x"}`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("非法地址应 400，得到 %d", resp.StatusCode)
	}
	if resp, _ := do("PUT", "/api/settings/telemetry", `{"enabled":true,"tiers":["profile"],"endpoint":"http://169.254.169.254/latest"}`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("云元数据地址应 400，得到 %d", resp.StatusCode)
	}

	// 开启：telemetry_consent_granted
	resp, v := do("PUT", "/api/settings/telemetry", `{"enabled":true,"tiers":["profile","detection"],"endpoint":""}`)
	if resp.StatusCode != 200 || v["enabled"] != true {
		t.Fatalf("开启失败: %d %v", resp.StatusCode, v)
	}
	installID, _ := v["installId"].(string)
	if installID == "" {
		t.Fatalf("开启后应有 installId: %v", v)
	}
	auditDetail(t, client, "telemetry_consent_granted", `{"enabled":true,"tiers":["profile","detection"]}`)

	// 开着改层：telemetry_consent_updated
	resp, v = do("PUT", "/api/settings/telemetry", `{"enabled":true,"tiers":["profile"],"endpoint":""}`)
	if resp.StatusCode != 200 || v["enabled"] != true {
		t.Fatalf("改层失败: %d %v", resp.StatusCode, v)
	}
	auditDetail(t, client, "telemetry_consent_updated", `{"enabled":true,"tiers":["profile"]}`)

	// 预览：返回 payload 且不写 telemetry_uploads
	before := countUploads(t, ctx, sqlDB)
	resp, v = do("POST", "/api/settings/telemetry/preview", `{"tiers":["profile"]}`)
	if resp.StatusCode != 200 || v["payload"] == nil || v["bytes"] == nil || v["stats"] == nil {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("预览失败: %d %s %v", resp.StatusCode, body, v)
	}
	if after := countUploads(t, ctx, sqlDB); after != before {
		t.Fatalf("预览不应写 telemetry_uploads: %d → %d", before, after)
	}
	if resp, _ := do("POST", "/api/settings/telemetry/preview", `{"tiers":["bogus"]}`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("预览非法层应 400，得到 %d", resp.StatusCode)
	}

	// 开启状态下立即上传：指向一个本地 httptest 接收端
	var received bool
	recv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = true
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"accepted":true}`))
	}))
	t.Cleanup(recv.Close)
	resp, v = do("PUT", "/api/settings/telemetry", `{"enabled":true,"tiers":["profile"],"endpoint":"`+recv.URL+`"}`)
	if resp.StatusCode != 200 {
		t.Fatalf("改地址失败: %d %v", resp.StatusCode, v)
	}
	oldSalt := int(v["saltVersion"].(float64))
	resp, v = do("POST", "/api/settings/telemetry/upload-now", "")
	if resp.StatusCode != 200 || v["status"] != "sent" || v["batchId"] == nil || !received {
		t.Fatalf("立即上传失败: %d %v received=%v", resp.StatusCode, v, received)
	}
	auditDetailContains(t, client, "telemetry_uploaded", `"status":"sent"`)

	// 撤销并忘记：installId 变化、saltVersion 递增、审计 telemetry_consent_revoked（forget=true）
	resp, v = do("POST", "/api/settings/telemetry/forget", "")
	if resp.StatusCode != 200 {
		t.Fatalf("撤销失败: %d %v", resp.StatusCode, v)
	}
	if v["installId"] == installID || v["enabled"] != false {
		t.Fatalf("撤销后应换 installId 并关闭: %v", v)
	}
	if int(v["saltVersion"].(float64)) != oldSalt+1 {
		t.Fatalf("撤销后 saltVersion 应递增: %v → %v", oldSalt, v["saltVersion"])
	}
	auditDetail(t, client, "telemetry_consent_revoked", "forget=true")

	// 未开启时 upload-now 返回 400
	if resp, _ := do("POST", "/api/settings/telemetry/upload-now", ""); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("未开启 upload-now 应 400，得到 %d", resp.StatusCode)
	}

	// 开启→关闭（PUT）：telemetry_consent_revoked
	if resp, _ := do("PUT", "/api/settings/telemetry", `{"enabled":true,"tiers":["profile"]}`); resp.StatusCode != 200 {
		t.Fatalf("重新开启失败: %d", resp.StatusCode)
	}
	resp, v = do("PUT", "/api/settings/telemetry", `{"enabled":false,"tiers":["profile"]}`)
	if resp.StatusCode != 200 || v["enabled"] != false {
		t.Fatalf("关闭失败: %d %v", resp.StatusCode, v)
	}
	auditDetail(t, client, "telemetry_consent_revoked", `{"enabled":false,"tiers":["profile"]}`)
}

func auditDetail(t *testing.T, client *ent.Client, action, detail string) {
	t.Helper()
	rows, err := client.AuditLog.Query().All(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.Action == action && row.Target != nil && *row.Target == "telemetry" && row.Detail != nil && *row.Detail == detail {
			return
		}
	}
	t.Fatalf("未找到审计 %s detail=%s", action, detail)
}

func auditDetailContains(t *testing.T, client *ent.Client, action, sub string) {
	t.Helper()
	rows, err := client.AuditLog.Query().All(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.Action == action && row.Target != nil && *row.Target == "telemetry" && row.Detail != nil && strings.Contains(*row.Detail, sub) {
			return
		}
	}
	t.Fatalf("未找到审计 %s 包含 %s", action, sub)
}

func countUploads(t *testing.T, ctx context.Context, db *sql.DB) int {
	t.Helper()
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM telemetry_uploads`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
