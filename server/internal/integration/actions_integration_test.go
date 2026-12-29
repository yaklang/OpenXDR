//go:build integration

package integration

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/internal/containment"
	"openxdr/server/internal/testdb"
)

type fakeActions struct {
	integration, group uuid.UUID
	wait               time.Duration
	actions            []containment.SignedAction
	receipt            containment.Receipt
	err                error
}

func (f *fakeActions) ClaimActions(_ context.Context, integration, group uuid.UUID, wait time.Duration) ([]containment.SignedAction, error) {
	f.integration, f.group, f.wait = integration, group, wait
	return f.actions, f.err
}

func (f *fakeActions) RecordReceipt(_ context.Context, integration, group, _ uuid.UUID, r containment.Receipt) error {
	f.integration, f.group, f.receipt = integration, group, r
	return f.err
}

func TestActionEndpoints(t *testing.T) {
	ctx, db := testdb.New(t)
	owner := db.User.Create().SetUsername("owner").SetPasswordHash("x").SetRole("admin").SaveX(ctx)
	g := db.Group.Create().SetName("A").SaveX(ctx)
	i := db.Integration.Create().SetName("waf").SetPurpose("test").SetOwnerID(owner.ID).SetEnabled(true).SetScopes([]string{ScopeActions, "assets:read"}).SaveX(ctx)
	db.IntegrationGroup.Create().SetIntegrationID(i.ID).SetGroupID(g.ID).SaveX(ctx)
	token := func(name string, scopes ...string) string {
		plain := "oxi_" + name + strings.Repeat("y", 40)
		db.IntegrationToken.Create().SetIntegrationID(i.ID).SetPrefix("oxi_" + name).SetTokenHash(TokenHash(plain)).SetScopes(scopes).SetExpiresAt(time.Now().Add(time.Hour)).SaveX(ctx)
		return plain
	}
	exec, reader := token("e", ScopeActions), token("r", "assets:read")
	fake := &fakeActions{actions: []containment.SignedAction{}}
	svc := &Service{DB: db, CursorKey: []byte(strings.Repeat("s", 32)), Actions: fake}
	h := svc.Handler()
	call := func(plain, path, body string, code int, contains string) string {
		t.Helper()
		r := httptest.NewRequest("POST", "/api/integration/v1/actions/"+path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+plain)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != code || !strings.Contains(w.Body.String(), contains) {
			t.Fatalf("%s %s 应为 %d %s，实际 %d %s", path, body, code, contains, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	receipt := uuid.NewString() + "/receipt"
	call("oxi_none", "claim", `{"wait":0}`, 401, "")
	call(reader, "claim", `{"wait":0}`, 403, "")
	call(reader, receipt, `{"outcome":"succeeded","code":"applied"}`, 403, "")
	call(exec, "claim", `{"wait":0}`, 200, `"actions":[]`)
	if fake.integration != i.ID || fake.group != g.ID {
		t.Fatal("身份只能取自令牌所属集成")
	}
	call(exec, "claim", `{"wait":10}`, 200, "")
	if db.LinkActivity.Query().CountX(ctx) != 0 {
		t.Fatal("空轮询不计任务")
	}
	if fake.wait != 10*time.Second {
		t.Fatalf("等待时间不对：%v", fake.wait)
	}
	for _, bad := range []string{`{"wait":11}`, `{"wait":-1}`, `x`, `{"wait":0}{}`} {
		call(exec, "claim", bad, 400, "invalid_argument")
	}
	fake.actions = []containment.SignedAction{{Payload: []byte(`{"v":1}`), Signature: []byte("sig")}}
	var out struct {
		Actions []struct{ Payload, Signature string }
	}
	if err := json.Unmarshal([]byte(call(exec, "claim", `{}`, 200, "")), &out); err != nil || len(out.Actions) != 1 {
		t.Fatal(out, err)
	}
	if db.LinkActivity.Query().OnlyX(ctx).Total != 1 {
		t.Fatal("应按实际领取任务计数")
	}
	if p, err := base64.StdEncoding.DecodeString(out.Actions[0].Payload); err != nil || string(p) != `{"v":1}` {
		t.Fatalf("原文应逐字节保留：%s %v", p, err)
	}

	call(exec, receipt, `{"outcome":"succeeded","code":"already_blocked","detail":"d","expiresAt":"2027-01-01T00:00:00Z"}`, 200, "recorded")
	if fake.receipt.Outcome != "succeeded" || fake.receipt.Code != "already_blocked" || fake.receipt.Detail != "d" || fake.receipt.ExpiresAt == nil {
		t.Fatalf("回执没有原样交过去：%+v", fake.receipt)
	}
	call(exec, "not-a-uuid/receipt", `{}`, 404, "not_found")
	for _, c := range []struct {
		err  error
		code int
		text string
	}{{containment.ErrExecutorOff, 503, "not_enabled"}, {containment.ErrActionNotFound, 404, "not_found"}, {containment.ErrReceiptConflict, 409, "conflict"},
		{containment.ErrReceiptInvalid, 400, "invalid_argument"}, {errors.New("db"), 503, "unavailable"}} {
		fake.err = c.err
		call(exec, receipt, `{}`, c.code, c.text)
	}
	fake.err = containment.ErrExecutorOff
	call(exec, "claim", `{}`, 503, "not_enabled")
	fake.err = nil

	// 回执不受人工写入的小额度限流：一次取走 10 条要能逐条回报
	svc.buckets, svc.writeBuckets = nil, nil
	for range 18 {
		call(exec, receipt, `{"outcome":"succeeded","code":"applied"}`, 200, "")
	}
	// 库里被直接改出冲突组合也不放行
	db.Integration.UpdateOne(i).SetScopes([]string{ScopeActions, "av:write"}).ExecX(ctx)
	call(exec, "claim", `{}`, 403, "")
	db.Integration.UpdateOne(i).SetScopes([]string{ScopeActions}).ExecX(ctx)
	db.IntegrationGroup.Create().SetIntegrationID(i.ID).SetGroupID(db.Group.Create().SetName("B").SaveX(ctx).ID).SaveX(ctx)
	call(exec, "claim", `{}`, 403, "exactly one")
	if !ActionsConflict([]string{ScopeActions, "incidents:resolve"}) || !ActionsConflict([]string{ScopeActions, "alerts:write"}) || ActionsConflict([]string{ScopeActions, "alerts:read"}) || ActionsConflict([]string{"alerts:write"}) {
		t.Fatal("冲突判断不对")
	}
}
