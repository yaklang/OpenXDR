//go:build integration

package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"openxdr/server/internal/containment"
	"openxdr/server/internal/customrule"
	"openxdr/server/internal/sigma"
	"openxdr/server/internal/testdb"
)

const testCustomRule = `title: Custom Marker
id: 7c1d2e3f-0000-4000-8000-00000000c0de
level: high
logsource:
  category: process_creation
  product: linux
detection:
  sel:
    CommandLine|contains: 'custom-marker'
  condition: sel
`

// 新建即生效、改关闭即失效、删掉即消失；写坏、重名、改 id 都拒绝；草稿能直接回测
func TestCustomRulesLifecycle(t *testing.T) {
	ctx, client := testdb.New(t)
	base, err := sigma.CompileSources(map[string]string{"base-1": strings.NewReplacer(
		"7c1d2e3f-0000-4000-8000-00000000c0de", "base-1", "Custom Marker", "Base").Replace(testCustomRule)})
	if err != nil {
		t.Fatal(err)
	}
	overlay := &sigma.Overlay{Base: base}
	loader := &customrule.Loader{DB: client, Rules: overlay}
	ts := httptest.NewServer(asAdmin(CustomRules(client, overlay, loader)))
	t.Cleanup(ts.Close)

	asset := client.Asset.Create().SetHostname("web").SetOs("linux").SaveX(ctx)
	client.Event.Create().SetTs(time.Now()).SetClassUID(1007).SetSource("agent").SetAssetID(asset.ID).
		SetRaw(json.RawMessage(`{"process":{"cmd_line":"sh -c custom-marker"}}`)).ExecX(ctx)

	body, _ := json.Marshal(customRuleBody{Content: testCustomRule, Enabled: true})
	resp, out := doJSON(t, ts, "POST", "/api/custom-rules/check?hours=1", string(body))
	var bt backtestResult
	if resp.StatusCode != http.StatusOK || json.Unmarshal(out, &bt) != nil || bt.MatchedCount != 1 {
		t.Fatalf("草稿回测应命中 1 条: %d %s", resp.StatusCode, out)
	}
	if overlay.TitleOf("7c1d2e3f-0000-4000-8000-00000000c0de") != "" {
		t.Fatal("回测不应让草稿生效")
	}

	if code := send(t, ts, "POST", "/api/custom-rules", string(body)); code != http.StatusOK {
		t.Fatalf("新建: %d", code)
	}
	raw := map[string]any{"process": map[string]any{"cmd_line": "custom-marker"}}
	if hits := overlay.Evaluate(1007, "linux", raw); len(hits) != 2 {
		t.Fatalf("保存后本节点立即生效: %d", len(hits))
	}
	if code := send(t, ts, "POST", "/api/custom-rules", string(body)); code != http.StatusConflict {
		t.Errorf("同 id 再建应 409: %d", code)
	}
	bad, _ := json.Marshal(customRuleBody{Content: strings.Replace(testCustomRule, "7c1d2e3f-0000-4000-8000-00000000c0de", "base-1", 1)})
	if code := send(t, ts, "POST", "/api/custom-rules", string(bad)); code != http.StatusBadRequest {
		t.Errorf("与内置规则重名应 400: %d", code)
	}
	if code := send(t, ts, "PUT", "/api/custom-rules/7c1d2e3f-0000-4000-8000-00000000c0de", string(bad)); code != http.StatusBadRequest {
		t.Errorf("不能改 id: %d", code)
	}

	off, _ := json.Marshal(customRuleBody{Content: testCustomRule, Enabled: false})
	if code := send(t, ts, "PUT", "/api/custom-rules/7c1d2e3f-0000-4000-8000-00000000c0de", string(off)); code != http.StatusOK {
		t.Fatalf("停用: %d", code)
	}
	if hits := overlay.Evaluate(1007, "linux", raw); len(hits) != 1 {
		t.Fatalf("停用后不再命中: %d", len(hits))
	}
	_, out = get(t, ts, "/api/custom-rules")
	var list []customRuleRow
	if json.Unmarshal(out, &list) != nil || len(list) != 1 || list[0].Title != "Custom Marker" || list[0].Enabled || list[0].CreatedBy != "admin" {
		t.Fatalf("列表: %s", out)
	}

	if code := send(t, ts, "DELETE", "/api/custom-rules/7c1d2e3f-0000-4000-8000-00000000c0de", ""); code != http.StatusNoContent {
		t.Fatalf("删除: %d", code)
	}
	if code := send(t, ts, "DELETE", "/api/custom-rules/7c1d2e3f-0000-4000-8000-00000000c0de", ""); code != http.StatusNotFound {
		t.Errorf("再删应 404: %d", code)
	}
}

func doJSON(t *testing.T, ts *httptest.Server, method, path, body string) (*http.Response, []byte) {
	t.Helper()
	req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var buf strings.Builder
	_, _ = io.Copy(&buf, resp.Body)
	return resp, []byte(buf.String())
}

// 内置规则开关：快路径依赖的规则关不掉；普通规则关掉后各节点过滤、重新打开后恢复；
// 并发各改一条不互相覆盖
func TestBuiltinRuleToggle(t *testing.T) {
	ctx, client := testdb.New(t)
	sources := map[string]string{}
	for _, id := range []string{"base-1", containment.RuleShellStdio, "c-0", "c-1", "c-2", "c-3", "c-4", "c-5", "c-6", "c-7"} {
		sources[id] = strings.NewReplacer("7c1d2e3f-0000-4000-8000-00000000c0de", id).Replace(testCustomRule)
	}
	base, err := sigma.CompileSources(sources)
	if err != nil {
		t.Fatal(err)
	}
	overlay := &sigma.Overlay{Base: base}
	loader := &customrule.Loader{DB: client, Rules: overlay}
	mux := http.NewServeMux()
	mux.Handle("PUT /api/rules/{id}/enabled", RuleToggle(client, overlay, loader))
	ts := httptest.NewServer(asAdmin(mux))
	t.Cleanup(ts.Close)

	if code := send(t, ts, "PUT", "/api/rules/"+containment.RuleShellStdio+"/enabled", `{"enabled":false}`); code != http.StatusBadRequest {
		t.Fatalf("快路径依赖的规则应拒绝禁用: %d", code)
	}
	if code := send(t, ts, "PUT", "/api/rules/nope/enabled", `{"enabled":false}`); code != http.StatusNotFound {
		t.Fatalf("不存在的规则: %d", code)
	}
	if code := send(t, ts, "PUT", "/api/rules/base-1/enabled", `{"enabled":false}`); code != http.StatusOK || !overlay.IsDisabled("base-1") {
		t.Fatalf("普通规则应能禁用: %d", code)
	}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			send(t, ts, "PUT", fmt.Sprintf("/api/rules/c-%d/enabled", i), `{"enabled":false}`)
		})
	}
	wg.Wait()
	disabled, err := customrule.LoadDisabled(ctx, client)
	if err != nil || len(disabled) != 9 {
		t.Fatalf("并发禁用丢了更新: %v %v", disabled, err)
	}
	if code := send(t, ts, "PUT", "/api/rules/base-1/enabled", `{"enabled":true}`); code != http.StatusOK || overlay.IsDisabled("base-1") {
		t.Fatalf("重新启用: %d", code)
	}
}

func TestCustomRuleToggleRemainsListedAndReloadsOnPeer(t *testing.T) {
	ctx, db := testdb.New(t)
	const id = "toggle-custom"
	base, err := sigma.CompileSources(map[string]string{containment.RuleShellStdio: markerRule(containment.RuleShellStdio)})
	if err != nil {
		t.Fatal(err)
	}
	local := &customrule.Loader{DB: db, Rules: &sigma.Overlay{Base: base}}
	peer := &customrule.Loader{DB: db, Rules: &sigma.Overlay{Base: base}}
	db.CustomRule.Create().SetID(id).SetContent(markerRule(id)).SetEnabled(true).
		SetCreatedBy("seed").SetUpdatedBy("seed").ExecX(ctx)
	mux := http.NewServeMux()
	mapRules(mux, db, local.Rules)
	mux.Handle("PUT /api/rules/{id}/enabled", RuleToggle(db, local.Rules, local))
	ts := httptest.NewServer(asAdmin(mux))
	t.Cleanup(ts.Close)
	raw := map[string]any{"process": map[string]any{"cmd_line": "custom-marker"}}
	checkActive := func(node *customrule.Loader, enabled bool) {
		t.Helper()
		hits := node.Rules.EvaluateCustom(1007, "linux", raw)
		if enabled && (len(hits) != 1 || hits[0].ID != id) || !enabled && len(hits) != 0 {
			t.Fatalf("启用状态 %t 与自定义规则命中不符: %v", enabled, hits)
		}
	}
	for _, node := range []*customrule.Loader{local, peer} {
		if err := node.Reload(ctx); err != nil {
			t.Fatal(err)
		}
		checkActive(node, true)
	}
	for _, enabled := range []bool{false, true} {
		body := fmt.Sprintf(`{"enabled":%t}`, enabled)
		resp, out := doJSON(t, ts, "PUT", "/api/rules/"+id+"/enabled", body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("切换自定义规则: %d %s", resp.StatusCode, out)
		}
		checkActive(local, enabled)
		if err := peer.Reload(ctx); err != nil {
			t.Fatal(err)
		}
		checkActive(peer, enabled)
		resp, out = get(t, ts, "/api/rules")
		var rows []ruleRow
		if resp.StatusCode != http.StatusOK || json.Unmarshal(out, &rows) != nil || len(rows) != 2 {
			t.Fatalf("内置规则和自定义规则应各列一次: %d %s", resp.StatusCode, out)
		}
		byID := map[string]ruleRow{}
		for _, row := range rows {
			byID[row.ID] = row
		}
		if r := byID[id]; !r.Custom || r.Enabled != enabled || r.Locked || r.Title != "Custom Marker" {
			t.Errorf("自定义规则的列表状态错误: %+v", r)
		}
		if r := byID[containment.RuleShellStdio]; !r.Locked || !r.Enabled || r.Custom {
			t.Errorf("内置保护规则的列表状态错误: %+v", r)
		}
	}
}
