//go:build integration

package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"openxdr/server/ent"
	"openxdr/server/ent/auditlog"
	"openxdr/server/internal/auth"
	"openxdr/server/internal/changerecords"
	"openxdr/server/internal/hostimport"
	"openxdr/server/internal/testdb"
)

const changeSourcePath = "/api/system-integrations/change-sources"

func changeSourceRequest(t *testing.T, h http.Handler, method, path string, body any, status int) []byte {
	t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(method, path, bytes.NewReader(data))
	r = r.WithContext(auth.WithUser(r.Context(), &ent.User{Username: "operator", Role: "admin"}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != status {
		t.Fatalf("%s %s 返回 %d，预期 %d：%s", method, path, w.Code, status, w.Body.String())
	}
	return w.Body.Bytes()
}

func TestChangeSourceRejectedWrites(t *testing.T) {
	ctx, db := testdb.New(t)
	src := db.ChangeSource.Create().SetRepo("ops/config").SaveX(ctx)
	h := ChangeRecords(db, nil, nil)
	path := changeSourcePath + "/" + src.ID.String()
	missing := changeSourcePath + "/" + uuid.NewString()
	for _, tc := range []struct {
		name, method, path string
		body               any
		status             int
	}{
		{"未知字段", "POST", changeSourcePath, map[string]string{"other": "x"}, 400},
		{"未知提供方", "POST", changeSourcePath, changeSourceInput{Provider: "other", Repo: "ops/test"}, 400},
		{"无效仓库", "PUT", path, changeSourceInput{Repo: "invalid"}, 400},
		{"无效分支", "PUT", path, changeSourceInput{Repo: "ops/test", Branch: "bad branch"}, 400},
		{"名称超长", "PUT", path, changeSourceInput{Repo: "ops/test", Name: strings.Repeat("名", 101)}, 400},
		{"重复来源", "POST", changeSourcePath, changeSourceInput{Repo: "ops/config"}, 409},
		{"无密钥时轮换令牌", "PUT", path, changeSourceInput{Repo: "ops/test", Token: "fixture"}, 503},
		{"更新无效ID", "PUT", changeSourcePath + "/bad", changeSourceInput{Repo: "ops/test"}, 404},
		{"更新缺失来源", "PUT", missing, changeSourceInput{Repo: "ops/test"}, 404},
		{"删除无效ID", "DELETE", changeSourcePath + "/bad", nil, 404},
		{"删除缺失来源", "DELETE", missing, nil, 404},
		{"同步无效ID", "POST", changeSourcePath + "/bad/sync", nil, 404},
		{"同步缺失来源", "POST", missing + "/sync", nil, 404},
		{"同步器未就绪", "POST", path + "/sync", nil, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changeSourceRequest(t, h, tc.method, tc.path, tc.body, tc.status)
			fresh := db.ChangeSource.Query().OnlyX(ctx)
			if fresh.ID != src.ID || fresh.Repo != src.Repo || !fresh.Enabled || len(fresh.Secret) != 0 || db.AuditLog.Query().CountX(ctx) != 0 {
				t.Fatalf("拒绝请求后数据库状态发生变化：%+v", fresh)
			}
		})
	}
}

func TestChangeSourceCredentialAndCursor(t *testing.T) {
	ctx, db := testdb.New(t)
	vault, err := hostimport.NewVault(base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	h := ChangeRecords(db, vault, nil)
	body := changeSourceInput{Repo: "ops/config", Branch: "main", Enabled: true, Token: "fixture-original"}
	raw := changeSourceRequest(t, h, "POST", changeSourcePath, body, 201)
	var row changeSourceRow
	if err := json.Unmarshal(raw, &row); err != nil {
		t.Fatal(err)
	}
	cursor := time.Now().UTC().Truncate(time.Second)
	db.ChangeSource.UpdateOneID(row.ID).SetSinceCursor(cursor).SetLastError("上次同步失败").ExecX(ctx)
	other := db.ChangeSource.Create().SetRepo("ops/other").SaveX(ctx)
	path := changeSourcePath + "/" + row.ID.String()
	body.Token = ""
	body.Name = "日常配置"
	changeSourceRequest(t, h, "PUT", path, body, 200)
	fresh := db.ChangeSource.GetX(ctx, row.ID)
	token, err := changerecords.OpenToken(ChangeTokenCipher(vault), fresh)
	if err != nil || token != "fixture-original" || fresh.SinceCursor == nil || !fresh.SinceCursor.Equal(cursor) || fresh.LastError != "上次同步失败" || fresh.Name != body.Name {
		t.Fatalf("更名后令牌或同步进度异常：%+v err=%v", fresh, err)
	}

	body.Repo, body.Token = other.Repo, "fixture-rollback"
	changeSourceRequest(t, h, "PUT", path, body, 409)
	body.Repo, body.Token = fresh.Repo, "invalid\ntoken"
	changeSourceRequest(t, h, "PUT", path, body, 400)
	after := db.ChangeSource.GetX(ctx, row.ID)
	if after.Repo != fresh.Repo || !bytes.Equal(after.Secret, fresh.Secret) || after.SinceCursor == nil || !after.SinceCursor.Equal(cursor) {
		t.Fatal("失败的更新覆盖了仓库、凭据或游标")
	}

	body.Token, body.Branch = "fixture-rotated", "release"
	raw = changeSourceRequest(t, h, "PUT", path, body, 200)
	if bytes.Contains(raw, []byte(body.Token)) {
		t.Fatal("更新响应包含令牌")
	}
	fresh = db.ChangeSource.GetX(ctx, row.ID)
	token, err = changerecords.OpenToken(ChangeTokenCipher(vault), fresh)
	if err != nil || token != body.Token || fresh.TokenHint != "••••ated" || fresh.Branch != body.Branch || fresh.SinceCursor != nil || fresh.LastError != "" {
		t.Fatalf("轮换令牌并切换分支后状态异常：%+v err=%v", fresh, err)
	}

	body.Token, body.ClearToken = "", true
	changeSourceRequest(t, h, "PUT", path, body, 200)
	fresh = db.ChangeSource.GetX(ctx, row.ID)
	if len(fresh.Secret) != 0 || fresh.TokenHint != "" {
		t.Fatal("清除令牌后仍有凭据")
	}
	if n := db.AuditLog.Query().Where(auditlog.ActionEQ("change_source_saved")).CountX(ctx); n != 4 {
		t.Fatalf("成功写入应有 4 条审计，得到 %d", n)
	}
}

func TestChangeSourceDeleteScope(t *testing.T) {
	ctx, db := testdb.New(t)
	h := ChangeRecords(db, nil, nil)
	asset := db.Asset.Create().SetHostname("gateway").SaveX(ctx)
	now := time.Now().UTC().Truncate(time.Second)
	add := func(src *ent.ChangeSource, sha string, at time.Time) *ent.ChangeRecord {
		rec := db.ChangeRecord.Create().SetSourceID(src.ID).SetRepo(src.Repo).SetSha(sha).SetCommittedAt(at).SaveX(ctx)
		db.ChangeRecordAsset.Create().SetChangeRecordID(rec.ID).SetAssetID(asset.ID).SetCommittedAt(at).ExecX(ctx)
		return rec
	}
	first := db.ChangeSource.Create().SetRepo("ops/first").SaveX(ctx)
	second := db.ChangeSource.Create().SetRepo("ops/second").SaveX(ctx)
	add(first, "aaaaaaaa1", now.Add(-time.Hour))
	newest := add(first, "aaaaaaaa2", now)
	keep := add(second, "bbbbbbbb1", now.Add(-time.Minute))
	raw := changeSourceRequest(t, h, "GET", changeSourcePath, nil, 200)
	var list struct {
		VaultConfigured bool
		Items           []changeSourceRow
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	counts := map[uuid.UUID]int{}
	for _, src := range list.Items {
		counts[src.ID] = src.RecordCount
	}
	if list.VaultConfigured || len(counts) != 2 || counts[first.ID] != 2 || counts[second.ID] != 1 {
		t.Fatalf("来源计数异常：%s", raw)
	}
	raw = changeSourceRequest(t, h, "GET", "/api/assets/"+asset.ID.String()+"/change-records?limit=1", nil, 200)
	var rows []assetChangeRecordRow
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].ID != newest.ID || rows[0].Files == nil || rows[0].Clues == nil {
		t.Fatalf("资产最近一条记录异常：%s", raw)
	}
	changeSourceRequest(t, h, "DELETE", changeSourcePath+"/"+first.ID.String(), nil, 204)
	if db.ChangeSource.Query().OnlyX(ctx).ID != second.ID || db.ChangeRecord.Query().OnlyX(ctx).ID != keep.ID || db.ChangeRecordAsset.Query().OnlyX(ctx).ChangeRecordID != keep.ID {
		t.Fatal("删除后的来源、记录或资产关联不符")
	}
	if n := db.AuditLog.Query().Where(auditlog.ActionEQ("change_source_deleted")).CountX(ctx); n != 1 {
		t.Fatalf("删除审计数 %d", n)
	}
}
