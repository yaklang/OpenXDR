//go:build integration

package api

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"openxdr/server/ent/auditlog"
	"openxdr/server/internal/runparam"
	"openxdr/server/internal/testdb"
)

// 运行参数：保存后生效并落库，另一个节点（新 Store）刷新后看到同样的值；
// 一批里有一项不合法整批不写；恢复默认删掉控制台的值；每项改动一条审计
func TestAPIRunParams(t *testing.T) {
	_, client := testdb.New(t)
	ctx := t.Context()
	params, err := runparam.New(client)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(RunParams(client, params))
	defer ts.Close()

	if code := send(t, ts, "PUT", "/api/settings/runparams", `{"changes":[{"key":"RETENTION_DAYS","value":"60"},{"key":"FP_SUPPRESS_DAYS","value":"500"}]}`); code != 400 {
		t.Fatalf("越界值应整批拒绝，得到 %d", code)
	}
	if params.Int("RETENTION_DAYS") != 30 {
		t.Fatal("被拒的批次不应部分生效")
	}
	for body, want := range map[string]int{
		`{"changes":[{"key":"NO_SUCH_PARAM","value":"1"}]}`: 400,
		`{"changes":[]}`: 400,
		`{"changes":[{"key":"RETENTION_DAYS","value":"60"}],"x":1}`: 400,
	} {
		if code := send(t, ts, "PUT", "/api/settings/runparams", body); code != want {
			t.Errorf("PUT %s = %d，期望 %d", body, code, want)
		}
	}
	if code := send(t, ts, "PUT", "/api/settings/runparams", `{"changes":[{"key":"RETENTION_DAYS","value":"60"},{"key":"BEACON_ENABLED","value":"false"},{"key":"MAINTENANCE_WINDOW","value":"01:00-04:00"}]}`); code != 200 {
		t.Fatalf("保存 = %d", code)
	}
	other, _ := runparam.New(client)
	if err := other.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if other.Int("RETENTION_DAYS") != 60 || other.Bool("BEACON_ENABLED") || other.Get("MAINTENANCE_WINDOW") != "01:00-04:00" {
		t.Fatalf("另一节点刷新后应看到新值：%d %v %q", other.Int("RETENTION_DAYS"), other.Bool("BEACON_ENABLED"), other.Get("MAINTENANCE_WINDOW"))
	}

	if code := send(t, ts, "PUT", "/api/settings/runparams", `{"changes":[{"key":"RETENTION_DAYS","reset":true}]}`); code != 200 {
		t.Fatalf("恢复默认 = %d", code)
	}
	_, out := get(t, ts, "/api/settings/runparams")
	var list []runparam.Entry
	if err := json.Unmarshal(out, &list); err != nil {
		t.Fatal(err)
	}
	src := map[string]runparam.Entry{}
	for _, e := range list {
		src[e.Key] = e
	}
	if e := src["RETENTION_DAYS"]; e.Value != "30" || e.Source != runparam.FromDefault {
		t.Fatalf("恢复默认后应为默认值：%+v", e)
	}
	if e := src["BEACON_ENABLED"]; e.Value != "false" || e.Source != runparam.FromConsole {
		t.Fatalf("控制台的值应保留：%+v", e)
	}
	if n := client.AuditLog.Query().Where(auditlog.ActionEQ("runparam_updated")).CountX(ctx); n != 4 {
		t.Fatalf("应有 4 条改动审计，实际 %d", n)
	}
	if params.Bool("CONNECTOR_INGEST_ENABLED") || params.Int("CONNECTOR_EVENTS_PER_MINUTE") != 30000 {
		t.Fatalf("连接器运行参数默认值不对: enabled=%v rate=%d", params.Bool("CONNECTOR_INGEST_ENABLED"), params.Int("CONNECTOR_EVENTS_PER_MINUTE"))
	}
	if code := send(t, ts, "PUT", "/api/settings/runparams", `{"changes":[{"key":"CONNECTOR_INGEST_ENABLED","value":"true"},{"key":"CONNECTOR_EVENTS_PER_MINUTE","value":"12000"}]}`); code != 200 {
		t.Fatalf("更新连接器运行参数失败 = %d", code)
	}
	if !params.Bool("CONNECTOR_INGEST_ENABLED") || params.Int("CONNECTOR_EVENTS_PER_MINUTE") != 12000 {
		t.Fatalf("连接器运行参数未立即生效: enabled=%v rate=%d", params.Bool("CONNECTOR_INGEST_ENABLED"), params.Int("CONNECTOR_EVENTS_PER_MINUTE"))
	}
}
