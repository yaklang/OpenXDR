//go:build integration

package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"openxdr/server/ent"
	"openxdr/server/ent/auditlog"
	entintel "openxdr/server/ent/intel"
	"openxdr/server/internal/intel"
	"openxdr/server/internal/response"
	"openxdr/server/internal/sigma"
	"openxdr/server/internal/suppress"
	"openxdr/server/internal/testdb"
)

func intelHandler(t *testing.T) (*httptest.Server, *ent.Client) {
	t.Helper()
	_, client := testdb.New(t)
	store := intel.New(client, time.Hour)
	ts := httptest.NewServer(Handler(client, nil, sigma.LoadDir(t.TempDir()), response.NewHub(client, false), suppress.New(client, time.Hour), store, nil))
	t.Cleanup(ts.Close)
	return ts, client
}

// 情报批量导入：类型自动识别、重复跳过、空行/注释忽略、默认 source/severity。
func TestAPIIntelImport(t *testing.T) {
	ts, _ := intelHandler(t)

	body := "1.2.3.4\n"
	body += "evil.example.net\n"
	body += "d41d8cd98f00b204e9800998ecf8427e\n"
	body += "evil.example.net\n" // 重复
	body += "\n# comment line\n"
	payload, _ := json.Marshal(map[string]string{"text": body})
	resp, err := postJSON(ts, "/api/intel/import", string(payload))
	if err != nil {
		t.Fatal(err)
	}
	out, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("import status = %d: %s", resp.StatusCode, out)
	}
	var res map[string]int
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatal(err)
	}
	if res["imported"] != 3 {
		t.Errorf("imported = %d, want 3", res["imported"])
	}
	if res["skipped"] != 1 {
		t.Errorf("skipped = %d, want 1", res["skipped"])
	}

	_, body2 := get(t, ts, "/api/intel")
	var rows []map[string]any
	if err := json.Unmarshal(body2, &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("应导入 3 条情报，实际 %d", len(rows))
	}
	kindBy := map[string]string{}
	for _, r := range rows {
		kindBy[r["value"].(string)] = r["kind"].(string)
	}
	if kindBy["1.2.3.4"] != "ip" || kindBy["evil.example.net"] != "domain" || kindBy["d41d8cd98f00b204e9800998ecf8427e"] != "hash" {
		t.Errorf("类型自动识别错误: %v", kindBy)
	}
}

// 分块导入整体一个事务：后面的块写入失败（含 NUL 的值 Postgres 不收）时，前面的块也不落库
func TestAPIIntelImportAtomic(t *testing.T) {
	ts, client := intelHandler(t)
	var b strings.Builder
	for i := range intelBatchChunk + 5 {
		fmt.Fprintf(&b, "host-%d.evil.example\n", i)
	}
	b.WriteString("bad\x00value.example\n")
	payload, _ := json.Marshal(map[string]string{"text": b.String()})
	resp, err := postJSON(ts, "/api/intel/import", string(payload))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 500 {
		t.Fatalf("写入失败应返回 500，实际 %d", resp.StatusCode)
	}
	if n := client.Intel.Query().CountX(t.Context()); n != 0 {
		t.Fatalf("失败的导入不应留下半截数据，实际 %d 条", n)
	}
}

// 单条情报创建：非法 kind 拒绝、重复值返回冲突。
func TestAPIIntelCreate(t *testing.T) {
	ts, _ := intelHandler(t)

	r, _ := postJSON(ts, "/api/intel", `{"kind":"ip","value":"5.6.7.8","source":"manual","severity":5}`)
	created, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if r.StatusCode != 201 {
		t.Fatalf("创建 status = %d: %s", r.StatusCode, created)
	}

	r2, _ := postJSON(ts, "/api/intel", `{"kind":"ip","value":"5.6.7.8"}`)
	r2.Body.Close()
	if r2.StatusCode != 409 {
		t.Errorf("重复情报应 409，得到 %d", r2.StatusCode)
	}

	r3, _ := postJSON(ts, "/api/intel", `{"kind":"url","value":"x"}`)
	r3.Body.Close()
	if r3.StatusCode != 400 {
		t.Errorf("非法 kind 应 400，得到 %d", r3.StatusCode)
	}

	// 私网/回环 IP 与越界 severity 拒绝
	for _, body := range []string{
		`{"kind":"ip","value":"10.66.1.5"}`,
		`{"kind":"ip","value":"127.0.0.1"}`,
		`{"kind":"ip","value":"5.6.7.9","severity":6}`,
	} {
		r, _ := postJSON(ts, "/api/intel", body)
		r.Body.Close()
		if r.StatusCode != 400 {
			t.Errorf("非法入参 %s 应 400，得到 %d", body, r.StatusCode)
		}
	}

	// 批量导入自动跳过私网/保留 IP 与已存在条目
	impPayload, _ := json.Marshal(map[string]string{"text": "5.6.7.8\n10.0.0.1\n127.0.0.1\n8.8.4.4\n"})
	r4, err := postJSON(ts, "/api/intel/import", string(impPayload))
	if err != nil {
		t.Fatal(err)
	}
	impOut, _ := io.ReadAll(r4.Body)
	r4.Body.Close()
	if r4.StatusCode != 200 {
		t.Fatalf("import status = %d: %s", r4.StatusCode, impOut)
	}
	var res map[string]int
	if err := json.Unmarshal(impOut, &res); err != nil {
		t.Fatal(err)
	}
	if res["imported"] != 1 || res["skipped"] != 3 {
		t.Errorf("期望 imported=1 skipped=3，实际 %+v", res)
	}
}

func importIntelJSON(t *testing.T, ts *httptest.Server, req map[string]any) (int, map[string]int) {
	t.Helper()
	payload, _ := json.Marshal(req)
	resp, err := postJSON(ts, "/api/intel/import", string(payload))
	if err != nil {
		t.Fatal(err)
	}
	out, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var res map[string]int
	if resp.StatusCode == 200 {
		if err := json.Unmarshal(out, &res); err != nil {
			t.Fatal(err)
		}
	}
	return resp.StatusCode, res
}

// 同来源重复导入是更新：刷新级别与到期、不产生重复；别的来源已有的值跳过不抢；
// replace 撤销本次清单里没有的旧条目，只动这个来源。
func TestAPIIntelImportUpsertAndReplace(t *testing.T) {
	ts, client := intelHandler(t)
	ctx := t.Context()
	client.Intel.Create().SetKind("ip").SetValue("9.9.9.9").SetSource("manual").SaveX(ctx)

	code, res := importIntelJSON(t, ts, map[string]any{"text": "1.2.3.4\nevil.example.net\n9.9.9.9\n", "source": "MISP", "severity": 3, "expiresInDays": 7})
	if code != 200 || res["imported"] != 2 || res["updated"] != 0 || res["skipped"] != 1 {
		t.Fatalf("首次导入 code=%d res=%v", code, res)
	}

	code, res = importIntelJSON(t, ts, map[string]any{"text": "1.2.3.4\n9.9.9.9\nnew.example.net\n", "source": "MISP", "severity": 5})
	if code != 200 || res["imported"] != 1 || res["updated"] != 1 || res["skipped"] != 1 || res["revoked"] != 0 {
		t.Fatalf("重复导入 code=%d res=%v", code, res)
	}
	row := client.Intel.Query().Where(entintel.ValueEQ("1.2.3.4")).OnlyX(ctx)
	if row.Severity != 5 || row.ExpiresAt != nil {
		t.Errorf("同来源重复导入应刷新级别与到期，实际 severity=%d expires=%v", row.Severity, row.ExpiresAt)
	}
	if n := client.Intel.Query().Where(entintel.SourceEQ("MISP")).CountX(ctx); n != 3 {
		t.Fatalf("不替换时旧条目保留，MISP 应 3 条，实际 %d", n)
	}
	if src := client.Intel.Query().Where(entintel.ValueEQ("9.9.9.9")).OnlyX(ctx).Source; src != "manual" {
		t.Errorf("别的来源的条目不应被抢走，实际 source=%s", src)
	}

	code, res = importIntelJSON(t, ts, map[string]any{"text": "new.example.net\n", "source": "MISP", "replace": true})
	if code != 200 || res["updated"] != 1 || res["revoked"] != 2 {
		t.Fatalf("替换导入 code=%d res=%v", code, res)
	}
	if n := client.Intel.Query().Where(entintel.SourceEQ("MISP")).CountX(ctx); n != 1 {
		t.Errorf("替换后 MISP 应只剩 1 条，实际 %d", n)
	}
	if n := client.Intel.Query().Where(entintel.SourceEQ("manual")).CountX(ctx); n != 1 {
		t.Errorf("替换不应动别的来源，manual 实际 %d", n)
	}

	// 没有有效条目还替换会清空来源，拒绝；feed: 来源归订阅所有，拒绝
	if code, _ := importIntelJSON(t, ts, map[string]any{"text": "10.0.0.1\n", "source": "MISP", "replace": true}); code != 400 {
		t.Errorf("无有效条目的替换应 400，得到 %d", code)
	}
	if code, _ := importIntelJSON(t, ts, map[string]any{"text": "1.2.3.4\n", "source": "feed:feodo"}); code != 400 {
		t.Errorf("feed: 来源导入应 400，得到 %d", code)
	}
	r, err := postJSON(ts, "/api/intel", `{"value":"1.2.3.4","source":"feed:feodo"}`)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != 400 {
		t.Errorf("feed: 来源单条新增应 400，得到 %d", r.StatusCode)
	}
}

// 按来源批量撤销：只删该来源，订阅条目与别的来源不受影响；来源分组计数以库为准且不含订阅。
func TestAPIIntelRevokeSource(t *testing.T) {
	ts, client := intelHandler(t)
	ctx := t.Context()
	for i := range 3 {
		client.Intel.Create().SetKind("domain").SetValue(fmt.Sprintf("m%d.example.net", i)).SetSource("MISP").SaveX(ctx)
	}
	client.Intel.Create().SetKind("domain").SetValue("keep.example.net").SetSource("manual").SaveX(ctx)
	client.Intel.Create().SetKind("domain").SetValue("feed.example.net").SetSource("feed:feodo").SaveX(ctx)

	_, body := get(t, ts, "/api/intel/sources")
	var sources []intelSourceCount
	if err := json.Unmarshal(body, &sources); err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, s := range sources {
		counts[s.Source] = s.Count
	}
	if len(counts) != 2 || counts["MISP"] != 3 || counts["manual"] != 1 {
		t.Fatalf("来源分组应为 MISP=3 manual=1，实际 %v", counts)
	}

	for _, q := range []string{"", "?source=", "?source=feed:feodo"} {
		resp, err := doReq(t, ts, "DELETE", "/api/intel"+q, "")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 400 {
			t.Errorf("DELETE /api/intel%s 应 400，得到 %d", q, resp.StatusCode)
		}
	}

	resp, err := doReq(t, ts, "DELETE", "/api/intel?source=MISP", "")
	if err != nil {
		t.Fatal(err)
	}
	out, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var res map[string]int
	if resp.StatusCode != 200 || json.Unmarshal(out, &res) != nil || res["revoked"] != 3 {
		t.Fatalf("批量撤销 status=%d body=%s", resp.StatusCode, out)
	}
	if n := client.Intel.Query().CountX(ctx); n != 2 {
		t.Errorf("应只剩 manual 与订阅各 1 条，实际 %d", n)
	}
	if n := client.AuditLog.Query().CountX(ctx); n == 0 {
		t.Error("批量撤销应记审计")
	}
}

// 情报白名单：必须写原因、太宽的拒绝、增删落审计；放行的值撞上情报不出命中，删掉后恢复
func TestAPIIntelAllowlist(t *testing.T) {
	_, client := testdb.New(t)
	store := intel.New(client, time.Hour)
	ts := httptest.NewServer(Handler(client, nil, sigma.LoadDir(t.TempDir()), response.NewHub(client, false), suppress.New(client, time.Hour), store, nil))
	defer ts.Close()
	ctx := t.Context()

	if code := send(t, ts, "POST", "/api/intel", `{"value":"6.6.6.6"}`); code != 201 {
		t.Fatalf("建情报 = %d", code)
	}
	for body, want := range map[string]int{
		`{"value":"6.6.6.0/24"}`:                                         400, // 没写原因
		`{"value":"0.0.0.0/0","reason":"x"}`:                             400, // 太宽
		`{"value":"com","reason":"x"}`:                                   400,
		`{"value":"6.6.6.0/24","reason":"x","expiresInDays":-1}`:         400,
		`{"value":"6.6.6.9/24","reason":"共用 CDN 出口","expiresInDays":30}`: 201,
		`{"value":"6.6.6.0/24","reason":"重复"}`:                           409, // 规范化后同一网段
	} {
		if code := send(t, ts, "POST", "/api/intel/allowlist", body); code != want {
			t.Errorf("POST %s = %d，期望 %d", body, code, want)
		}
	}
	_, out := get(t, ts, "/api/intel/allowlist")
	var rows []intelAllowRow
	if err := json.Unmarshal(out, &rows); err != nil || len(rows) != 1 || rows[0].Value != "6.6.6.0/24" || rows[0].ExpiresAt == nil {
		t.Fatalf("白名单列表 = %s (%v)", out, err)
	}

	raw := map[string]any{"dst_endpoint": map[string]any{"ip": "6.6.6.6"}}
	if hits := store.Match(raw, time.Now()); len(hits) != 0 {
		t.Fatalf("白名单内的地址不应出情报命中：%v", hits)
	}
	if code := send(t, ts, "DELETE", "/api/intel/allowlist/"+rows[0].ID.String(), ""); code != 204 {
		t.Fatalf("删白名单 = %d", code)
	}
	if hits := store.Match(raw, time.Now()); len(hits) != 1 {
		t.Fatalf("删掉白名单后应恢复命中：%v", hits)
	}
	for _, action := range []string{"intel_allow_created", "intel_allow_deleted"} {
		if n := client.AuditLog.Query().Where(auditlog.ActionEQ(action)).CountX(ctx); n != 1 {
			t.Errorf("审计 %s 条数 = %d", action, n)
		}
	}
}
