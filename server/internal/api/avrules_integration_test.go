//go:build integration

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/auditlog"
	"openxdr/server/internal/testdb"
)

func TestAVRulesLifecycleAndAudit(t *testing.T) {
	ctx, db := testdb.New(t)
	admin := &ent.User{Username: "admin", Role: "admin"}
	viewer := &ent.User{Username: "viewer", Role: "viewer"}
	server := httptest.NewServer(as(admin, AVRules(db)))
	t.Cleanup(server.Close)
	do := func(u *ent.User, method, path, body string) (*http.Response, []byte) {
		t.Helper()
		var r *http.Request
		if body == "" {
			r = httptest.NewRequest(method, path, nil)
		} else {
			r = httptest.NewRequest(method, path, strings.NewReader(body))
		}
		w := httptest.NewRecorder()
		as(u, AVRules(db)).ServeHTTP(w, r)
		resp := w.Result()
		b := w.Body.Bytes()
		return resp, b
	}
	// 校验：engine / name / content / 重复
	for _, c := range []struct {
		body string
		code int
	}{
		{`{"engine":"other","name":"r1","content":"x"}`, 400},
		{`{"engine":"clamav","name":"bad name","content":"x"}`, 400},
		{`{"engine":"clamav","name":"r1","content":"  "}`, 400},
		{`{"engine":"clamav","name":"r1","content":"` + strings.Repeat("x", maxAVRuleContent+1) + `"}`, 400},
		{`{"engine":"clamav","name":"r1","content":"` + strings.Repeat("x", maxAVRuleBody) + `"}`, 413},
	} {
		resp, body := do(admin, "POST", "/api/av/rules", c.body)
		if resp.StatusCode != c.code {
			t.Fatalf("校验用例 %s: 期望 %d 得到 %d %s", c.body[:min(len(c.body), 60)], c.code, resp.StatusCode, body)
		}
	}
	resp, body := do(admin, "POST", "/api/av/rules", `{"engine":"clamav","name":"eicar","content":"EICAR-Test-Signature"}`)
	if resp.StatusCode != 201 {
		t.Fatalf("创建失败: %d %s", resp.StatusCode, body)
	}
	var created avRuleRow
	if err := json.Unmarshal(body, &created); err != nil {
		t.Fatal(err)
	}
	if created.Version != 1 || !created.Enabled || created.UpdatedBy == "" || len(created.SHA256) != 64 || created.Content != "EICAR-Test-Signature" {
		t.Fatalf("创建结果不对: %+v", created)
	}
	// 重复 engine+name → 409
	if resp, _ := do(admin, "POST", "/api/av/rules", `{"engine":"clamav","name":"eicar","content":"other"}`); resp.StatusCode != 409 {
		t.Fatalf("重复应 409: %d", resp.StatusCode)
	}
	// viewer 可读不可写
	if resp, b := do(viewer, "GET", "/api/av/rules", ""); resp.StatusCode != 200 || !strings.Contains(string(b), "eicar") {
		t.Fatalf("viewer 读取失败: %d %s", resp.StatusCode, b)
	}
	if resp, _ := do(viewer, "POST", "/api/av/rules", `{"engine":"yara","name":"x","content":"rule x {}"}`); resp.StatusCode != 403 {
		t.Fatalf("viewer 写入应 403: %d", resp.StatusCode)
	}
	if resp, _ := do(viewer, "PUT", "/api/av/rules/"+created.ID.String(), `{"enabled":false}`); resp.StatusCode != 403 {
		t.Fatalf("viewer 修改应 403: %d", resp.StatusCode)
	}
	// content 变则 version+1、重算 sha256；enabled 变不改 version
	resp, body = do(admin, "PUT", "/api/av/rules/"+created.ID.String(), `{"content":"EICAR-Test-Signature-2"}`)
	if resp.StatusCode != 200 {
		t.Fatalf("更新失败: %d %s", resp.StatusCode, body)
	}
	var updated avRuleRow
	_ = json.Unmarshal(body, &updated)
	if updated.Version != 2 || updated.SHA256 == created.SHA256 || updated.Content != "EICAR-Test-Signature-2" {
		t.Fatalf("内容更新应升版本重算哈希: %+v", updated)
	}
	resp, body = do(admin, "PUT", "/api/av/rules/"+created.ID.String(), `{"enabled":false}`)
	_ = json.Unmarshal(body, &updated)
	if resp.StatusCode != 200 || updated.Version != 2 || updated.Enabled {
		t.Fatalf("enabled 更新不应升版本: %d %+v", resp.StatusCode, updated)
	}
	// 同内容再 PUT 不升版本
	resp, body = do(admin, "PUT", "/api/av/rules/"+created.ID.String(), `{"content":"EICAR-Test-Signature-2"}`)
	_ = json.Unmarshal(body, &updated)
	if updated.Version != 2 {
		t.Fatalf("内容未变不应升版本: %+v", updated)
	}
	// 两人同时改同一条：只有一个成功，版本号对应唯一的内容
	db.AVRule.Use(func(next ent.Mutator) ent.Mutator {
		return ent.MutateFunc(func(ctx context.Context, m ent.Mutation) (ent.Value, error) {
			if content, ok := m.Field("content"); ok && content == "mine" {
				db.AVRule.UpdateOneID(created.ID).SetContent("theirs").SetVersion(3).ExecX(ctx)
			}
			return next.Mutate(ctx, m)
		})
	})
	if resp, body := do(admin, "PUT", "/api/av/rules/"+created.ID.String(), `{"content":"mine"}`); resp.StatusCode != 409 {
		t.Fatalf("版本冲突应 409: %d %s", resp.StatusCode, body)
	}
	if got := db.AVRule.GetX(ctx, created.ID); got.Content != "theirs" || got.Version != 3 {
		t.Fatalf("冲突的修改不应生效: %+v", got)
	}
	// 审计动作
	for _, action := range []string{"av_rule_created", "av_rule_updated"} {
		if n, err := db.AuditLog.Query().Where(auditlog.ActionEQ(action)).Count(ctx); err != nil || n == 0 {
			t.Fatalf("缺审计 %s: %v", action, err)
		}
	}
	// 删除
	if resp, _ := do(admin, "DELETE", "/api/av/rules/"+created.ID.String(), ""); resp.StatusCode != 204 {
		t.Fatalf("删除失败: %d", resp.StatusCode)
	}
	if n, err := db.AuditLog.Query().Where(auditlog.ActionEQ("av_rule_deleted")).Count(ctx); err != nil || n != 1 {
		t.Fatalf("缺删除审计: %v", err)
	}
	if resp, _ := do(admin, "DELETE", "/api/av/rules/"+uuid.NewString(), ""); resp.StatusCode != 404 {
		t.Fatalf("删不存在应 404: %d", resp.StatusCode)
	}
}
