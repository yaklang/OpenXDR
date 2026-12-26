//go:build integration

package api

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	entintel "openxdr/server/ent/intel"
	"openxdr/server/internal/intel"
	"openxdr/server/internal/response"
	"openxdr/server/internal/sigma"
	"openxdr/server/internal/suppress"
	"openxdr/server/internal/testdb"
)

// 人工确认风险（closed）写入 IOC，改判误报（false_positive）撤销；失败不影响原状态。
func TestIncidentStatusConfirmsAndRevokesIOC(t *testing.T) {
	ctx, db := testdb.New(t)
	store := intel.New(db, time.Hour)
	hash := strings.Repeat("a", 64)
	inc := db.Incident.Create().SetStatus("triaged").SetTitle("evil").SetGraph(json.RawMessage(`{}`)).SaveX(ctx)
	ev := db.Event.Create().SetTs(time.Now()).SetClassUID(1001).SetSource("agent").
		SetRaw(json.RawMessage(`{"activity_id":1,"file":{"path":"/tmp/evil.bin","sha256":"` + hash + `"}}`)).SaveX(ctx)
	db.Alert.Create().SetTs(time.Now()).SetRuleID("r").SetSeverity(4).SetIncidentID(inc.ID).SetEventID(ev.ID).SaveX(ctx)
	ts := httptest.NewServer(asAdmin(Handler(db, nil, sigma.LoadDir(t.TempDir()), response.NewHub(db, false), suppress.New(db, time.Hour), store, nil)))
	t.Cleanup(ts.Close)

	resp, err := postJSON(ts, "/api/incidents/"+inc.ID.String()+"/status", `{"status":"closed","note":"确认恶意"}`)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 204 {
		t.Fatalf("结案失败: %d", resp.StatusCode)
	}
	row, err := db.Intel.Query().Where(entintel.KindEQ(entintel.KindHash), entintel.ValueEQ(hash)).Only(ctx)
	if err != nil || row.Source != "confirmed" || row.Severity != 4 || row.ExpiresAt == nil {
		t.Fatalf("closed 应写 IOC: %+v %v", row, err)
	}
	if !strings.Contains(noteText(row.Note), "by=admin") {
		t.Fatalf("备注应记录操作者: %v", row.Note)
	}
	// 情报库立即重载生效
	if hits := store.Match(map[string]any{"file": map[string]any{"sha256": hash}}, time.Now()); len(hits) != 1 {
		t.Fatalf("确认后应立即可命中: %v", hits)
	}
	// 改判误报撤销 IOC
	resp, err = postJSON(ts, "/api/incidents/"+inc.ID.String()+"/status", `{"status":"false_positive","note":"误报"}`)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 204 {
		t.Fatalf("改判误报失败: %d", resp.StatusCode)
	}
	if n, _ := db.Intel.Query().Where(entintel.ValueEQ(hash)).Count(ctx); n != 0 {
		t.Fatalf("误报应撤销确认 IOC: %d", n)
	}
	if hits := store.Match(map[string]any{"file": map[string]any{"sha256": hash}}, time.Now()); len(hits) != 0 {
		t.Fatalf("撤销后不应命中: %v", hits)
	}
	// 重新确认后人工重开（open）同样撤销 IOC
	resp, err = postJSON(ts, "/api/incidents/"+inc.ID.String()+"/status", `{"status":"closed","note":"再次确认"}`)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 204 {
		t.Fatalf("再次结案失败: %d", resp.StatusCode)
	}
	resp, err = postJSON(ts, "/api/incidents/"+inc.ID.String()+"/status", `{"status":"open"}`)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 204 {
		t.Fatalf("重开失败: %d", resp.StatusCode)
	}
	if n, _ := db.Intel.Query().Where(entintel.ValueEQ(hash)).Count(ctx); n != 0 {
		t.Fatalf("重开应撤销确认 IOC: %d", n)
	}
	if hits := store.Match(map[string]any{"file": map[string]any{"sha256": hash}}, time.Now()); len(hits) != 0 {
		t.Fatalf("重开后不应命中: %v", hits)
	}
	// 授权活动（authorized）同样撤销确认
	resp, err = postJSON(ts, "/api/incidents/"+inc.ID.String()+"/status", `{"status":"closed","note":"再次确认"}`)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	resp, err = postJSON(ts, "/api/incidents/"+inc.ID.String()+"/status", `{"status":"authorized","note":"授权活动"}`)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 204 {
		t.Fatalf("授权活动失败: %d", resp.StatusCode)
	}
	if n, _ := db.Intel.Query().Where(entintel.ValueEQ(hash)).Count(ctx); n != 0 {
		t.Fatalf("authorized 应撤销确认 IOC: %d", n)
	}
}

func noteText(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// 批量结案同样按状态确认/撤销
func TestBatchStatusConfirmsIOC(t *testing.T) {
	ctx, db := testdb.New(t)
	store := intel.New(db, time.Hour)
	hash := strings.Repeat("b", 64)
	inc := db.Incident.Create().SetStatus("triaged").SetTitle("evil").SetGraph(json.RawMessage(`{}`)).SaveX(ctx)
	ev := db.Event.Create().SetTs(time.Now()).SetClassUID(1001).SetSource("agent").
		SetRaw(json.RawMessage(`{"activity_id":1,"file":{"path":"/tmp/evil.bin","sha256":"` + hash + `"}}`)).SaveX(ctx)
	db.Alert.Create().SetTs(time.Now()).SetRuleID("r").SetSeverity(4).SetIncidentID(inc.ID).SetEventID(ev.ID).SaveX(ctx)
	ts := httptest.NewServer(asAdmin(Handler(db, nil, sigma.LoadDir(t.TempDir()), response.NewHub(db, false), suppress.New(db, time.Hour), store, nil)))
	t.Cleanup(ts.Close)
	resp, err := postJSON(ts, "/api/incidents/batch-status", `{"ids":["`+inc.ID.String()+`"],"status":"closed","note":"确认"}`)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("批量结案失败: %d", resp.StatusCode)
	}
	if n, _ := db.Intel.Query().Where(entintel.KindEQ(entintel.KindHash), entintel.ValueEQ(hash)).Count(ctx); n != 1 {
		t.Fatalf("批量 closed 应写 IOC: %d", n)
	}
}
