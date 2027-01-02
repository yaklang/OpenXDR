//go:build integration

package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/internal/questions"
	"openxdr/server/internal/standingrules"
	"openxdr/server/internal/testdb"
)

// 待答问题按组可见、证据只在详情里；只有平台管理员能作答，档位受规矩模板约束，作答不能重复
func TestQuestionsAPI(t *testing.T) {
	ctx, client := testdb.New(t)
	g := client.Group.Create().SetName("ops").SaveX(ctx)
	other := client.Group.Create().SetName("other").SaveX(ctx)
	host := client.Asset.Create().SetHostname("raid").SetGroupID(g.ID).SaveX(ctx)
	admin := client.User.Create().SetUsername("root").SetPasswordHash("x").SetRole("admin").SaveX(ctx)
	ana := client.User.Create().SetUsername("ana").SetPasswordHash("x").SetRole("analyst").SaveX(ctx)
	client.GroupMember.Create().SetGroupID(g.ID).SetUserID(ana.ID).SetRole("admin").SaveX(ctx)
	f := client.Finding.Create().SetGroupID(g.ID).SetAssetID(host.ID).SetKey("k").SetTitle("t").SaveX(ctx)
	mine, err := questions.Ask(ctx, client, questions.Request{Kind: "authorization", SubjectKind: "domain", Subject: "scan.example.com", Groups: []uuid.UUID{g.ID}, Finding: &f.ID, Note: "钥匙注释 evil"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := questions.Ask(ctx, client, questions.Request{Kind: "owner", SubjectKind: "ip", Subject: "203.0.113.7", Groups: []uuid.UUID{other.ID}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := standingrules.SeedBuiltins(ctx, client); err != nil {
		t.Fatal(err)
	}
	rules := client.StandingRule.Query().AllX(ctx)
	h := Control(client, nil)
	asAdmin := httptest.NewServer(as(admin, h))
	t.Cleanup(asAdmin.Close)
	asAna := httptest.NewServer(as(ana, h))
	t.Cleanup(asAna.Close)
	get := func(s *httptest.Server, path string, v any) int {
		t.Helper()
		resp, err := http.Get(s.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if v != nil {
			_ = json.NewDecoder(resp.Body).Decode(v)
		}
		return resp.StatusCode
	}
	post := func(s *httptest.Server, path, body string) int {
		t.Helper()
		resp, err := http.Post(s.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	var rows []questionRow
	if get(asAna, "/api/questions", &rows); len(rows) != 1 || rows[0].ID != mine.Question.ID || rows[0].SubjectLabel != "scan[.]example[.]com" || rows[0].DomainGroup != "example.com" || len(rows[0].Scopes) != 1 || rows[0].Scopes[0] != "example.com" || rows[0].FindingCount != 1 {
		t.Fatalf("组管理员只看本组问题：%+v", rows)
	}
	if get(asAdmin, "/api/questions", &rows); len(rows) != 2 {
		t.Fatalf("平台管理员看全部：%d", len(rows))
	}
	var d questionDetail
	if code := get(asAna, "/api/questions/"+mine.Question.ID.String(), &d); code != http.StatusOK || len(d.Evidence) != 1 || d.Evidence[0].Note != "钥匙注释 evil" || len(d.Findings) != 1 || d.Findings[0].Hostname != "raid" {
		t.Fatalf("详情带证据与关联待办：%d %+v", code, d)
	}
	path := "/api/questions/" + mine.Question.ID.String() + "/answer"
	if code := post(asAna, path, `{"choice":"grant","content":"红队授权"}`); code != http.StatusForbidden {
		t.Fatalf("组管理员不能作答：%d", code)
	}
	if code := post(asAdmin, path, `{"choice":"grant"}`); code != http.StatusBadRequest {
		t.Fatalf("授权须写范围：%d", code)
	}
	if code := post(asAdmin, path, `{"choice":"grant","content":"红队授权","approveAll":true}`); code != http.StatusBadRequest {
		t.Fatalf("不认识的字段拒绝：%d", code)
	}
	if code := post(asAdmin, path, `{"choice":"grant","content":"proj_001 红队授权","expiresInDays":14}`); code != http.StatusOK {
		t.Fatalf("管理员作答：%d", code)
	}
	if code := post(asAdmin, path, `{"choice":"grant","content":"再答一次"}`); code != http.StatusConflict {
		t.Fatalf("不能重复作答：%d", code)
	}
	if get(asAdmin, "/api/questions?status=answered", &rows); len(rows) != 1 || rows[0].FactRef == "" || rows[0].Answer == nil || rows[0].Answer.ExpiresAt == nil {
		t.Fatalf("已答历史带写回的事实与到期：%+v", rows)
	}
	// 共享托管类域：API 层拒绝父域范围，只能按完整主机名授权
	cos, _ := questions.Ask(ctx, client, questions.Request{Kind: "authorization", SubjectKind: "domain", Subject: "examplebucket-1250000000.cos.ap-guangzhou.myqcloud.com", Groups: []uuid.UUID{g.ID}}, time.Now())
	cosPath := "/api/questions/" + cos.Question.ID.String() + "/answer"
	if get(asAdmin, "/api/questions", &rows); !slices.ContainsFunc(rows, func(r questionRow) bool { return r.ID == cos.Question.ID && len(r.Scopes) == 0 }) {
		t.Fatalf("共享域不给父域选项：%+v", rows)
	}
	if code := post(asAdmin, cosPath, `{"choice":"grant","content":"客户桶","scope":"myqcloud.com"}`); code != http.StatusBadRequest {
		t.Fatalf("共享域的父域范围应拒绝：%d", code)
	}
	if code := post(asAdmin, cosPath, `{"choice":"grant","content":"客户桶"}`); code != http.StatusOK {
		t.Fatalf("按完整主机名授权：%d", code)
	}
	// 档位受规矩模板约束：「指向不存在目标的密钥」只允许 human
	var stale, swap string
	for _, r := range rules {
		switch r.BuiltinKey {
		case standingrules.TplStaleConnArchive:
			stale = r.ID.String()
		case standingrules.TplLowMemAddSwap:
			swap = r.ID.String()
		}
	}
	rq, _ := questions.Ask(ctx, client, questions.Request{Kind: "policy", SubjectKind: "rule", Subject: stale, Groups: []uuid.UUID{g.ID}}, time.Now())
	if code := post(asAdmin, "/api/questions/"+rq.Question.ID.String()+"/answer", `{"choice":"rule","ruleId":"`+stale+`","tier":"auto"}`); code != http.StatusBadRequest {
		t.Fatalf("模板不允许的档位应拒绝：%d", code)
	}
	if code := post(asAdmin, "/api/questions/"+rq.Question.ID.String()+"/answer", `{"choice":"rule","ruleId":"`+swap+`","tier":"propose"}`); code != http.StatusBadRequest {
		t.Fatalf("只能调整被问到的规矩：%d", code)
	}
	if code := post(asAdmin, "/api/questions/"+rq.Question.ID.String()+"/answer", `{"choice":"rule","ruleId":"`+stale+`","tier":"human"}`); code != http.StatusOK {
		t.Fatalf("选规矩与档位：%d", code)
	}

	// 跨组问题详情裁剪：同一问题涉及组 g 与 other 时，组 g 用户只能看到本组事件/待办/证据，不能看到 other 组的主机名或标题
	otherHost := client.Asset.Create().SetHostname("secret-other-host").SetGroupID(other.ID).SaveX(ctx)
	incMine := client.Incident.Create().SetTitle("本组事件标题").SetStatus("triaged").SetGraph([]byte(`{}`)).SaveX(ctx)
	client.Alert.Create().SetTs(time.Now()).SetRuleID("r1").SetSeverity(4).SetAssetID(host.ID).SetIncidentID(incMine.ID).SaveX(ctx)
	incOther := client.Incident.Create().SetTitle("他组机密事件").SetStatus("triaged").SetGraph([]byte(`{}`)).SaveX(ctx)
	client.Alert.Create().SetTs(time.Now()).SetRuleID("r2").SetSeverity(4).SetAssetID(otherHost.ID).SetIncidentID(incOther.ID).SaveX(ctx)
	fMine := client.Finding.Create().SetGroupID(g.ID).SetAssetID(host.ID).SetKey("k-cross-a").SetTitle("本组待办").SaveX(ctx)
	fOther := client.Finding.Create().SetGroupID(other.ID).SetAssetID(otherHost.ID).SetKey("k-cross-b").SetTitle("他组机密待办").SaveX(ctx)

	sharedQ, err := questions.Ask(ctx, client, questions.Request{
		Kind: "owner", SubjectKind: "ip", Subject: "198.51.100.77",
		Groups: []uuid.UUID{g.ID}, Incident: &incMine.ID, Finding: &fMine.ID, Note: "本组证据原文",
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := questions.Ask(ctx, client, questions.Request{
		Kind: "owner", SubjectKind: "ip", Subject: "198.51.100.77",
		Groups: []uuid.UUID{other.ID}, Incident: &incOther.ID, Finding: &fOther.ID, Note: "他组机密证据",
	}, time.Now()); err != nil {
		t.Fatal(err)
	}

	var anaDetail, adminDetail questionDetail
	if code := get(asAna, "/api/questions/"+sharedQ.Question.ID.String(), &anaDetail); code != http.StatusOK {
		t.Fatalf("组用户看跨组问题详情失败：%d", code)
	}
	if len(anaDetail.Incidents) != 1 || anaDetail.Incidents[0].ID != incMine.ID || anaDetail.Incidents[0].Title != "本组事件标题" {
		t.Fatalf("非全局 admin 不应看到他组事件：%+v", anaDetail.Incidents)
	}
	if len(anaDetail.Findings) != 1 || anaDetail.Findings[0].ID != fMine.ID || anaDetail.Findings[0].Hostname != "raid" {
		t.Fatalf("非全局 admin 不应看到他组待办或主机名：%+v", anaDetail.Findings)
	}
	if len(anaDetail.Evidence) != 1 || anaDetail.Evidence[0].Note != "本组证据原文" {
		t.Fatalf("非全局 admin 不应看到他组证据：%+v", anaDetail.Evidence)
	}
	if anaDetail.IncidentCount != 1 || anaDetail.FindingCount != 1 {
		t.Fatalf("非全局 admin 计数应与裁剪后一致：inc=%d find=%d", anaDetail.IncidentCount, anaDetail.FindingCount)
	}
	if code := get(asAdmin, "/api/questions/"+sharedQ.Question.ID.String(), &adminDetail); code != http.StatusOK || len(adminDetail.Incidents) != 2 || len(adminDetail.Findings) != 2 || len(adminDetail.Evidence) != 2 {
		t.Fatalf("全局 admin 应看到全部关联条目：%d %+v", code, adminDetail)
	}

	// 列表同样裁剪：他组主机作主题时不透出主机名，计数只算看得见的事件与待办
	assetQ, err := questions.Ask(ctx, client, questions.Request{Kind: "owner", SubjectKind: "asset", Subject: otherHost.ID.String(), Groups: []uuid.UUID{g.ID}, Finding: &fMine.ID}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := questions.Ask(ctx, client, questions.Request{Kind: "owner", SubjectKind: "asset", Subject: otherHost.ID.String(), Groups: []uuid.UUID{other.ID}, Finding: &fOther.ID}, time.Now()); err != nil {
		t.Fatal(err)
	}
	rowOf := func(rows []questionRow, id uuid.UUID) questionRow {
		t.Helper()
		i := slices.IndexFunc(rows, func(r questionRow) bool { return r.ID == id })
		if i < 0 {
			t.Fatalf("列表里没有问题 %s：%+v", id, rows)
		}
		return rows[i]
	}
	get(asAna, "/api/questions", &rows)
	if r := rowOf(rows, assetQ.Question.ID); strings.Contains(r.SubjectLabel, "secret-other-host") || r.FindingCount != 1 {
		t.Fatalf("列表不应透出他组主机名、计数应裁剪：%+v", r)
	}
	if r := rowOf(rows, sharedQ.Question.ID); r.IncidentCount != 1 || r.FindingCount != 1 {
		t.Fatalf("列表计数应与详情一致：%+v", r)
	}
	get(asAdmin, "/api/questions", &rows)
	if r := rowOf(rows, assetQ.Question.ID); r.SubjectLabel != "secret-other-host" || r.FindingCount != 2 {
		t.Fatalf("全局 admin 看到完整主机名与计数：%+v", r)
	}
	if r := rowOf(rows, sharedQ.Question.ID); r.IncidentCount != 2 || r.FindingCount != 2 {
		t.Fatalf("全局 admin 计数不裁剪：%+v", r)
	}
}

func TestVoidedQuestionsAndAssetParkAPI(t *testing.T) {
	ctx, client := testdb.New(t)
	g := client.Group.Create().SetName("lab").SaveX(ctx)
	host := client.Asset.Create().SetHostname("TESTSRV").SetGroupID(g.ID).SaveX(ctx)
	admin := client.User.Create().SetUsername("root").SetPasswordHash("x").SetRole("admin").SaveX(ctx)
	analyst := client.User.Create().SetUsername("analyst").SetPasswordHash("x").SetRole("analyst").SaveX(ctx)
	client.GroupMember.Create().SetGroupID(g.ID).SetUserID(analyst.ID).SetRole("analyst").SaveX(ctx)

	now := time.Now().UTC()
	fResolved := client.Finding.Create().SetGroupID(g.ID).SetAssetID(host.ID).SetKey("collect:silent").SetTitle("静默").
		SetStatus("resolved").SetResolvedAt(now.Add(-2 * time.Hour)).SetResolvedBy("system").SaveX(ctx)
	staleQ := client.Question.Create().SetKind("owner").SetSubjectKind("ip").SetSubject("198.51.100.99").
		SetGroupIds([]uuid.UUID{g.ID}).SetFindingIds([]uuid.UUID{fResolved.ID}).
		SetStatus("open").SetCreatedBy("system").SetCreatedAt(now.Add(-26 * time.Hour)).SetUpdatedAt(now.Add(-26 * time.Hour)).SaveX(ctx)
	if n, err := questions.VoidSweep(ctx, client, now); err != nil || n != 1 {
		t.Fatalf("VoidSweep: n=%d err=%v", n, err)
	}

	mux := http.NewServeMux()
	mux.Handle("/api/questions", Control(client, nil))
	mux.Handle("/api/questions/", Control(client, nil))
	mux.Handle("/api/assets", Handler(client, nil, nil, nil, nil, nil, nil))
	mux.Handle("/api/assets/", Handler(client, nil, nil, nil, nil, nil, nil))

	asAdmin := httptest.NewServer(as(admin, mux))
	t.Cleanup(asAdmin.Close)
	asAnalyst := httptest.NewServer(as(analyst, mux))
	t.Cleanup(asAnalyst.Close)

	post := func(s *httptest.Server, path, body string) int {
		t.Helper()
		resp, err := http.Post(s.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}

	// 1. ?status=voided 返回已作废问题，非法 status 返回 400
	resp, err := http.Get(asAdmin.URL + "/api/questions?status=voided")
	if err != nil {
		t.Fatal(err)
	}
	var voidedRows []questionRow
	_ = json.NewDecoder(resp.Body).Decode(&voidedRows)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(voidedRows) != 1 || voidedRows[0].ID != staleQ.ID || voidedRows[0].Answer == nil || voidedRows[0].Answer.Choice != "voided_resolved" {
		t.Fatalf("GET /api/questions?status=voided 返回异常：code=%d rows=%+v", resp.StatusCode, voidedRows)
	}
	badResp, err := http.Get(asAdmin.URL + "/api/questions?status=invalid")
	if err != nil {
		t.Fatal(err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("非法 status 应返回 400：%d", badResp.StatusCode)
	}

	// 2. 停机保留仅管理员可操作，原因必填，GET /api/assets 返回停机保留元数据，取消后恢复
	if code := post(asAnalyst, "/api/assets/"+host.ID.String()+"/park", `{"reason":"测试关机"}`); code != http.StatusForbidden {
		t.Fatalf("非管理员不应允许设置停机保留：%d", code)
	}
	if code := post(asAdmin, "/api/assets/"+host.ID.String()+"/park", `{"reason":"  "}`); code != http.StatusBadRequest {
		t.Fatalf("空原因应返回 400：%d", code)
	}
	if code := post(asAdmin, "/api/assets/"+host.ID.String()+"/park", `{"reason":"测试机平时关机保留"}`); code != http.StatusOK {
		t.Fatalf("管理员设置停机保留应成功：%d", code)
	}
	if code := post(asAdmin, "/api/assets/"+host.ID.String()+"/park", `{"reason":"重复"}`); code != http.StatusConflict {
		t.Fatalf("重复设置停机保留应返回 409：%d", code)
	}

	aResp, err := http.Get(asAdmin.URL + "/api/assets")
	if err != nil {
		t.Fatal(err)
	}
	var assets []struct {
		ID           uuid.UUID  `json:"id"`
		ParkedAt     *time.Time `json:"parkedAt"`
		ParkedBy     *string    `json:"parkedBy"`
		ParkedReason *string    `json:"parkedReason"`
	}
	_ = json.NewDecoder(aResp.Body).Decode(&assets)
	aResp.Body.Close()
	if len(assets) != 1 || assets[0].ParkedAt == nil || assets[0].ParkedBy == nil || *assets[0].ParkedBy != "root" || assets[0].ParkedReason == nil || *assets[0].ParkedReason != "测试机平时关机保留" {
		t.Fatalf("GET /api/assets 应返回停机保留字段：%+v", assets)
	}

	if code := post(asAnalyst, "/api/assets/"+host.ID.String()+"/unpark", `{}`); code != http.StatusForbidden {
		t.Fatalf("非管理员不应允许取消停机保留：%d", code)
	}
	if code := post(asAdmin, "/api/assets/"+host.ID.String()+"/unpark", `{}`); code != http.StatusOK {
		t.Fatalf("管理员取消停机保留应成功：%d", code)
	}
}

// 问题与运维意图的列表先按作用域过滤再取前 500：别组数据占满前 500 条时，本组的仍要看得到；
// 意图与 incident 同一口径，跨组登记的整条不可见
func TestQuestionAndIntentListScopeBeforeLimit(t *testing.T) {
	ctx, client := testdb.New(t)
	g := client.Group.Create().SetName("ops").SaveX(ctx)
	other := client.Group.Create().SetName("other").SaveX(ctx)
	host := client.Asset.Create().SetHostname("dd").SetGroupID(g.ID).SaveX(ctx)
	outside := client.Asset.Create().SetHostname("x").SetGroupID(other.ID).SaveX(ctx)
	ana := client.User.Create().SetUsername("ana").SetPasswordHash("x").SetRole("analyst").SaveX(ctx)
	client.GroupMember.Create().SetGroupID(g.ID).SetUserID(ana.ID).SetRole("viewer").SaveX(ctx)

	base := time.Now().Add(-time.Hour)
	intent := func(at time.Time, assets ...uuid.UUID) {
		client.Intent.Create().SetCreatedAt(at).SetCreatedBy("integration:x").SetKeyFingerprint("SHA256:x").SetSourceAddr("10.0.0.1").
			SetAssetIds(assets).SetCategory("troubleshoot").SetStartsAt(at).SetExpiresAt(at.Add(time.Hour)).ExecX(ctx)
	}
	ask := func(subject string, at time.Time, groups ...uuid.UUID) {
		client.Question.Create().SetKind("owner").SetSubjectKind("ip").SetSubject(subject).SetGroupIds(groups).
			SetCreatedBy("system").SetCreatedAt(at).ExecX(ctx)
	}
	// 本组的排在最后：意图按创建时间倒序，待答问题按创建时间正序
	intent(base, host.ID)
	intent(base, host.ID, outside.ID)
	ask("198.51.100.1", base.Add(time.Hour), g.ID)
	ask("198.51.100.2", base.Add(time.Hour), g.ID, other.ID)
	for i := range 505 {
		intent(base.Add(time.Duration(i+1)*time.Second), outside.ID)
		ask(fmt.Sprintf("10.9.%d.%d", i/256, i%256), base.Add(time.Duration(i)*time.Second), other.ID)
	}

	ts := httptest.NewServer(as(ana, Control(client, nil)))
	t.Cleanup(ts.Close)
	list := func(path string, out any) {
		t.Helper()
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 || json.NewDecoder(resp.Body).Decode(out) != nil {
			t.Fatalf("%s：%d", path, resp.StatusCode)
		}
	}
	var intents []intentRow
	list("/api/intents", &intents)
	if len(intents) != 1 || len(intents[0].AssetIDs) != 1 || intents[0].AssetIDs[0] != host.ID || !slices.Equal(intents[0].Hostnames, []string{"dd"}) {
		t.Fatalf("只应看到全在本组的那条意图：%+v", intents)
	}
	var qs []questionRow
	list("/api/questions", &qs)
	if len(qs) != 2 {
		t.Fatalf("本组涉及的两条问题都应看得到：%d", len(qs))
	}
}

// 批量续期 API：组权限隔离（只看得到自己组的批次与事实）、挑着答、单条失败不连累、不可扩大范围、非管理员不能作答
func TestRenewalBatchAPIAndGroupScope(t *testing.T) {
	ctx, client := testdb.New(t)
	g1 := client.Group.Create().SetName("ops").SaveX(ctx)
	g2 := client.Group.Create().SetName("other").SaveX(ctx)
	admin := client.User.Create().SetUsername("root").SetPasswordHash("x").SetRole("admin").SaveX(ctx)
	ana := client.User.Create().SetUsername("ana").SetPasswordHash("x").SetRole("analyst").SaveX(ctx)
	client.GroupMember.Create().SetGroupID(g1.ID).SetUserID(ana.ID).SetRole("admin").SaveX(ctx)

	now := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	exp := now.Add(48 * time.Hour)
	mkGrant := func(gid *uuid.UUID, host string) uuid.UUID {
		var groups []uuid.UUID
		if gid != nil {
			groups = []uuid.UUID{*gid}
		}
		res, err := questions.Ask(ctx, client, questions.Request{Kind: "authorization", SubjectKind: "domain", Subject: host, Groups: groups}, now)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := client.Tx(ctx)
		if err != nil {
			t.Fatal(err)
		}
		out, err := questions.Answer(ctx, tx, res.Question.ID, questions.AnswerInput{Choice: "grant", Content: "授权 " + host, ExpiresInDays: 30}, "root", "127.0.0.1", now)
		if err != nil {
			_ = tx.Rollback()
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		client.Fact.UpdateOneID(out.Fact.ID).SetExpiresAt(exp).ExecX(ctx)
		return out.Fact.ID
	}

	f1 := mkGrant(&g1.ID, "a.ops.example.com")
	f2 := mkGrant(&g1.ID, "b.ops.example.com")
	f3 := mkGrant(&g1.ID, "c.ops.example.com")
	_ = mkGrant(&g2.ID, "secret.other.example.com")
	_ = mkGrant(nil, "global.example.com")

	if added, err := questions.RenewalSweep(ctx, client, now); err != nil || added != 5 {
		t.Fatalf("RenewalSweep: added=%d err=%v", added, err)
	}

	h := Control(client, nil)
	asAdmin := httptest.NewServer(as(admin, h))
	t.Cleanup(asAdmin.Close)
	asAna := httptest.NewServer(as(ana, h))
	t.Cleanup(asAna.Close)

	get := func(s *httptest.Server, path string, v any) int {
		t.Helper()
		resp, err := http.Get(s.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if v != nil {
			_ = json.NewDecoder(resp.Body).Decode(v)
		}
		return resp.StatusCode
	}
	post := func(s *httptest.Server, path, body string, v any) int {
		t.Helper()
		resp, err := http.Post(s.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if v != nil {
			_ = json.NewDecoder(resp.Body).Decode(v)
		}
		return resp.StatusCode
	}

	// 1. 组用户只看到本组（g1）的续期批次，看不到 g2 与全局
	var anaRows, adminRows []questionRow
	if code := get(asAna, "/api/questions?status=open", &anaRows); code != http.StatusOK || len(anaRows) != 1 || anaRows[0].SubjectKind != "renewal" || anaRows[0].RenewalSummary == nil || anaRows[0].RenewalSummary.Total != 3 {
		t.Fatalf("组用户应只看到本组 1 个批次（含 3 条）：code=%d rows=%+v", code, anaRows)
	}
	if code := get(asAdmin, "/api/questions?status=open", &adminRows); code != http.StatusOK || len(adminRows) != 3 {
		t.Fatalf("平台管理员应看到全部 3 个批次（g1/g2/global）：code=%d len=%d", code, len(adminRows))
	}

	g1BatchID := anaRows[0].ID
	var otherBatchID uuid.UUID
	for _, r := range adminRows {
		if r.ID != g1BatchID {
			otherBatchID = r.ID
			break
		}
	}
	if code := get(asAna, "/api/questions/"+otherBatchID.String(), nil); code != http.StatusForbidden {
		t.Fatalf("组用户看他组/全局续期批次应返回 403：%d", code)
	}

	// 2. 组用户可查看本组批次明细，但不能作答
	var detail questionDetail
	if code := get(asAna, "/api/questions/"+g1BatchID.String(), &detail); code != http.StatusOK || len(detail.RenewalItems) != 3 {
		t.Fatalf("本组批次详情应含 3 条明细：code=%d len=%d", code, len(detail.RenewalItems))
	}
	if code := post(asAna, "/api/questions/"+g1BatchID.String()+"/answer", `{"choice":"grant"}`, nil); code != http.StatusForbidden {
		t.Fatalf("非平台管理员不能作答续期批次：%d", code)
	}

	// 3. 平台管理员挑着答：f1 续 15 天，f2 不续，f3 传非法天数 500（单条失败不连累前两条）
	var ans1 struct {
		QuestionStatus string                        `json:"questionStatus"`
		Succeeded      int                           `json:"succeeded"`
		Failed         int                           `json:"failed"`
		Remaining      int                           `json:"remaining"`
		RenewalResults []questions.RenewalItemResult `json:"renewalResults"`
	}
	body1 := fmt.Sprintf(`{"items":[{"factId":"%s","choice":"grant","expiresInDays":15},{"factId":"%s","choice":"deny"},{"factId":"%s","choice":"grant","expiresInDays":500}]}`, f1, f2, f3)
	if code := post(asAdmin, "/api/questions/"+g1BatchID.String()+"/answer", body1, &ans1); code != http.StatusOK || ans1.Succeeded != 2 || ans1.Failed != 1 || ans1.Remaining != 1 || ans1.QuestionStatus != "open" {
		t.Fatalf("部分作答结果异常：code=%d res=%+v", code, ans1)
	}

	// 4. 再答完剩余 f3，问题关闭
	var ans2 struct {
		QuestionStatus string `json:"questionStatus"`
		Succeeded      int    `json:"succeeded"`
		Remaining      int    `json:"remaining"`
	}
	body2 := fmt.Sprintf(`{"items":[{"factId":"%s","choice":"grant","expiresInDays":30}]}`, f3)
	if code := post(asAdmin, "/api/questions/"+g1BatchID.String()+"/answer", body2, &ans2); code != http.StatusOK || ans2.Succeeded != 1 || ans2.Remaining != 0 || ans2.QuestionStatus != "answered" {
		t.Fatalf("补答最后一条应结案：code=%d res=%+v", code, ans2)
	}
	if code := post(asAdmin, "/api/questions/"+g1BatchID.String()+"/answer", `{"choice":"grant"}`, nil); code != http.StatusConflict {
		t.Fatalf("已结案批次再答应返回 409：%d", code)
	}
}
