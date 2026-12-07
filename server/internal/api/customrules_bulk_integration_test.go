//go:build integration

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"openxdr/server/ent"
	"openxdr/server/ent/auditlog"
	"openxdr/server/internal/customrule"
	"openxdr/server/internal/sigma"
	"openxdr/server/internal/testdb"
)

func markerRule(id string) string {
	return strings.Replace(testCustomRule, "7c1d2e3f-0000-4000-8000-00000000c0de", id, 1)
}

func uploadRules(t *testing.T, handler http.Handler, files map[string][]byte, enabled bool) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	if enabled {
		if err := form.WriteField("enabled", "true"); err != nil {
			t.Fatal(err)
		}
	}
	for name, data := range files {
		part, err := form.CreateFormFile("file", name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := part.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/custom-rules/import", &body)
	req.Header.Set("Content-Type", form.FormDataContentType())
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	return w
}

func TestCustomRuleImportMixed(t *testing.T) {
	ctx, db := testdb.New(t)
	base, err := sigma.CompileSources(map[string]string{"builtin": markerRule("builtin")})
	if err != nil {
		t.Fatal(err)
	}
	overlay := &sigma.Overlay{Base: base}
	handler := asAdmin(CustomRules(db, overlay, &customrule.Loader{DB: db, Rules: overlay}))
	zeekRule := func(id string) string {
		return strings.Replace(markerRule(id), "product: linux", "product: zeek", 1)
	}
	pipeRule := strings.Replace(markerRule("pipe-1"), "category: process_creation", "category: pipe_created", 1)
	files := map[string][]byte{
		"pack.zip": buildTestZip(t, map[string]string{
			"linux/multi.yaml": strings.Join([]string{markerRule("fresh"), "title: [", markerRule("builtin")}, "\n---\n"),
			"zeek/r1.yml":      zeekRule("zeek-1"),
			"zeek/r2.yml":      zeekRule("zeek-2"),
			"win/pipe.yml":     pipeRule,
		}),
		"duplicate.yml": []byte(markerRule("fresh")),
	}
	for _, step := range []struct {
		enabled           bool
		imported, skipped int
	}{
		{false, 1, 2},
		{true, 0, 3}, // 重传时即使要求启用，也应保留原记录的状态。
	} {
		w := uploadRules(t, handler, files, step.enabled)
		var result importResult
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &result) != nil ||
			result.Imported != step.imported || result.Skipped != step.skipped || result.Unsupported != 3 || result.Failed != 1 || result.Enabled != step.enabled ||
			len(result.UnsupportedReasons) != 2 ||
			result.UnsupportedReasons[0].Reason != "数据源未覆盖: product=zeek" || result.UnsupportedReasons[0].Count != 2 || len(result.UnsupportedReasons[0].Sources) != 2 ||
			result.UnsupportedReasons[1].Reason != "数据源未覆盖: pipe_created" || result.UnsupportedReasons[1].Count != 1 ||
			len(result.Errors) != 1 || result.Errors[0].Source != "linux/multi.yaml #2" || result.Errors[0].Reason == "" {
			t.Fatalf("混合导入 enabled=%t: %d %s", step.enabled, w.Code, w.Body)
		}
		row := db.CustomRule.Query().OnlyX(ctx)
		if row.ID != "fresh" || row.Enabled || row.Content != markerRule("fresh") || row.CreatedBy != "admin" || overlay.TitleOf("fresh") != "" {
			t.Fatalf("默认停用的规则应保留原文和创建人: %+v", row)
		}
	}
	if n := db.AuditLog.Query().Where(auditlog.ActionEQ("custom_rule_imported")).CountX(ctx); n != 1 {
		t.Fatalf("重传后成功导入审计应仍为一条，得到 %d", n)
	}

	w := uploadRules(t, handler, map[string][]byte{"active.yml": []byte(markerRule("active"))}, true)
	raw := map[string]any{"process": map[string]any{"cmd_line": "custom-marker"}}
	if hits := overlay.EvaluateCustom(1007, "linux", raw); w.Code != http.StatusOK || len(hits) != 1 || hits[0].ID != "active" {
		t.Fatalf("显式启用后应立即命中新规则: %d %s 命中 %v", w.Code, w.Body, hits)
	}
}

func TestCustomRuleImportConflictRollsBackEarlierChunk(t *testing.T) {
	ctx, db := testdb.New(t)
	overlay := &sigma.Overlay{Base: &sigma.Engine{}}
	handler := asAdmin(CustomRules(db, overlay, &customrule.Loader{DB: db, Rules: overlay}))

	// 在导入端读完已有 ID 后写入最后一个 ID，稳定重现第二批撞主键。
	const conflict = "claimed"
	claim := sync.OnceFunc(func() {
		db.CustomRule.Create().SetID(conflict).SetContent(markerRule(conflict)).
			SetCreatedBy("other").SetUpdatedBy("other").ExecX(ctx)
	})
	db.CustomRule.Intercept(ent.InterceptFunc(func(next ent.Querier) ent.Querier {
		return ent.QuerierFunc(func(ctx context.Context, q ent.Query) (ent.Value, error) {
			value, err := next.Query(ctx, q)
			if err == nil {
				claim()
			}
			return value, err
		})
	}))
	var docs []string
	for i := range importBulkChunk {
		docs = append(docs, markerRule(fmt.Sprintf("bulk-%d", i)))
	}
	docs = append(docs, markerRule(conflict))
	w := uploadRules(t, handler, map[string][]byte{"batch.yml": []byte(strings.Join(docs, "---\n"))}, true)
	if w.Code != http.StatusConflict {
		t.Fatalf("第二批冲突应返回 409: %d %s", w.Code, w.Body)
	}
	if row := db.CustomRule.Query().OnlyX(ctx); row.ID != conflict || row.CreatedBy != "other" {
		t.Fatalf("冲突后应只剩另一请求的规则: %+v", row)
	}
	if n := db.AuditLog.Query().Where(auditlog.ActionEQ("custom_rule_imported")).CountX(ctx); n != 0 {
		t.Fatalf("回滚后仍有 %d 条成功导入审计", n)
	}
}

func TestCustomRuleBatchActions(t *testing.T) {
	ctx, db := testdb.New(t)
	overlay := &sigma.Overlay{Base: &sigma.Engine{}}
	loader := &customrule.Loader{DB: db, Rules: overlay}
	for _, id := range []string{"a", "b", "keep"} {
		db.CustomRule.Create().SetID(id).SetContent(markerRule(id)).SetEnabled(id == "keep").
			SetCreatedBy("seed").SetUpdatedBy("seed").ExecX(ctx)
	}
	if err := loader.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	handler := asAdmin(CustomRules(db, overlay, loader))
	raw := map[string]any{"process": map[string]any{"cmd_line": "custom-marker"}}
	for _, action := range []string{"enable", "disable", "delete"} {
		ids := []string{"b", "missing", "a"}
		body, _ := json.Marshal(map[string]any{"action": action, "ids": ids})
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/custom-rules/batch", bytes.NewReader(body)))
		var result struct{ Affected int }
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Affected != 2 {
			t.Fatalf("批量 %s: %d %s", action, w.Code, w.Body)
		}
		var hits []string
		for _, rule := range overlay.Evaluate(1007, "linux", raw) {
			hits = append(hits, rule.ID)
		}
		slices.Sort(hits)
		want := []string{"keep"}
		if action == "enable" {
			want = []string{"a", "b", "keep"}
		}
		if !slices.Equal(hits, want) {
			t.Fatalf("%s 后命中 %v，期望 %v", action, hits, want)
		}
		if action == "delete" {
			if row := db.CustomRule.Query().OnlyX(ctx); row.ID != "keep" || row.UpdatedBy != "seed" {
				t.Fatalf("未选中的规则被改动: %+v", row)
			}
		} else {
			for _, id := range []string{"a", "b"} {
				if row := db.CustomRule.GetX(ctx, id); row.Enabled != (action == "enable") || row.UpdatedBy != "admin" {
					t.Fatalf("%s 后规则状态或修改人错误: %+v", action, row)
				}
			}
		}
		entry := db.AuditLog.Query().Where(auditlog.ActionEQ("custom_rule_batch"), auditlog.TargetEQ(action)).OnlyX(ctx)
		var detail struct {
			IDs                 []string
			Requested, Affected int
		}
		if entry.Detail == nil || json.Unmarshal([]byte(*entry.Detail), &detail) != nil ||
			!slices.Equal(detail.IDs, ids) || detail.Requested != 3 || detail.Affected != 2 {
			t.Fatalf("批量 %s 审计未记录请求范围与实际行数: %+v", action, entry)
		}
	}
}
