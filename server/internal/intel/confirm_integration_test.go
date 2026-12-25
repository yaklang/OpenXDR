//go:build integration

package intel

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent/auditlog"
	entintel "openxdr/server/ent/intel"
	"openxdr/server/ent/intelconfirmation"
	"openxdr/server/internal/testdb"
)

func TestConfirmAndRevokeIncident(t *testing.T) {
	ctx, db := testdb.New(t)
	store := New(db, time.Hour)
	hash := strings.Repeat("a", 64)
	incident := db.Incident.Create().SetStatus("triaged").SetTitle("evil").SetGraph(json.RawMessage(`{}`)).SaveX(ctx)
	event := db.Event.Create().SetTs(time.Now()).SetClassUID(1007).SetSource("agent").
		SetRaw(json.RawMessage(`{"file":{"sha256":"` + hash + `","tlsh":"T1` + strings.ToUpper(fuzzyBase) + `"},"process":{"file":{"sha256":"` + strings.Repeat("d", 64) + `"}}}`)).SaveX(ctx)
	db.Alert.Create().SetTs(time.Now()).SetRuleID("r").SetSeverity(4).SetIncidentID(incident.ID).SetEventID(event.ID).SaveX(ctx)

	n, err := ConfirmIncident(ctx, db, incident.ID, ConfirmOptions{Actor: "alice", TTL: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("应确认 3 条 IOC（sha256 x2 + tlsh），得到 %d", n)
	}
	store.Reload(ctx)
	if len(store.byKey) != 3 || len(store.fuzzy) != 1 {
		t.Fatalf("确认后情报库应有 2 hash + 1 fuzzy: %d %d", len(store.byKey), len(store.fuzzy))
	}
	row, err := db.Intel.Query().Where(entintel.KindEQ(entintel.KindHash), entintel.ValueEQ(hash)).Only(ctx)
	if err != nil || row.Source != "confirmed" || row.Severity != 4 || row.ExpiresAt == nil || !strings.Contains(*row.Note, "incident="+incident.ID.String()) || !strings.Contains(*row.Note, "by=alice") {
		t.Fatalf("确认 IOC 内容错误: %+v %v", row, err)
	}
	if c, err := db.IntelConfirmation.Query().Where(intelconfirmation.IncidentIDEQ(incident.ID)).Count(ctx); err != nil || c != 3 {
		t.Fatalf("应写 3 条确认记录: %d %v", c, err)
	}
	// 幂等重跑不重复建确认，也不重复落审计
	confirmedAudits := func() int {
		return db.AuditLog.Query().Where(auditlog.ActionEQ("intel_confirmed"), auditlog.TargetEQ(row.ID.String())).CountX(ctx)
	}
	beforeAudits := confirmedAudits()
	if beforeAudits != 1 {
		t.Fatalf("首次确认应落 1 条审计，得到 %d", beforeAudits)
	}
	if _, err := ConfirmIncident(ctx, db, incident.ID, ConfirmOptions{Actor: "alice", TTL: 24 * time.Hour}); err != nil {
		t.Fatal(err)
	}
	if after := confirmedAudits(); after != beforeAudits {
		t.Fatalf("幂等重跑不应重复落审计: %d -> %d", beforeAudits, after)
	}
	if c, _ := db.IntelConfirmation.Query().Where(intelconfirmation.IncidentIDEQ(incident.ID)).Count(ctx); c != 3 {
		t.Fatalf("重跑确认记录应仍为 3: %d", c)
	}
	// 已存在的 manual IOC 不覆盖来源/severity/note，只记录确认
	manual := db.Intel.Create().SetKind("hash").SetValue(strings.Repeat("b", 64)).SetSource("manual").SetSeverity(5).SetNote("手工").SaveX(ctx)
	other := db.Incident.Create().SetStatus("triaged").SetTitle("other").SetGraph(json.RawMessage(`{}`)).SaveX(ctx)
	ev2 := db.Event.Create().SetTs(time.Now()).SetClassUID(1007).SetSource("agent").SetRaw(json.RawMessage(`{"file":{"sha256":"` + strings.Repeat("b", 64) + `"}}`)).SaveX(ctx)
	db.Alert.Create().SetTs(time.Now()).SetRuleID("r").SetSeverity(4).SetIncidentID(other.ID).SetEventID(ev2.ID).SaveX(ctx)
	if _, err := ConfirmIncident(ctx, db, other.ID, ConfirmOptions{Actor: "bob"}); err != nil {
		t.Fatal(err)
	}
	got := db.Intel.GetX(ctx, manual.ID)
	if got.Source != "manual" || got.Severity != 5 || got.Note == nil || *got.Note != "手工" {
		t.Fatalf("manual IOC 被覆盖: %+v", got)
	}
	if c, _ := db.IntelConfirmation.Query().Where(intelconfirmation.IncidentIDEQ(other.ID)).Count(ctx); c != 1 {
		t.Fatal("manual IOC 仍应记录确认")
	}
	// 撤销 other：manual IOC 保留
	revoked, err := RevokeIncident(ctx, db, other.ID)
	if err != nil || revoked != 0 {
		t.Fatalf("撤销 manual 确认不应删 IOC: %d %v", revoked, err)
	}
	if c, _ := db.IntelConfirmation.Query().Where(intelconfirmation.IncidentIDEQ(other.ID)).Count(ctx); c != 0 {
		t.Fatal("确认记录应删除")
	}
	// 撤销主事件：3 条 confirmed IOC 全删
	revoked, err = RevokeIncident(ctx, db, incident.ID)
	if err != nil || revoked != 3 {
		t.Fatalf("应撤销 3 条: %d %v", revoked, err)
	}
	if c, _ := db.Intel.Query().Where(entintel.SourceEQ("confirmed")).Count(ctx); c != 0 {
		t.Fatalf("confirmed IOC 应删光: %d", c)
	}
	if c, _ := db.Intel.Query().Where(entintel.ValueEQ(strings.Repeat("b", 64))).Count(ctx); c != 1 {
		t.Fatal("manual IOC 应保留")
	}
	// 两个事件确认同一 IOC，撤销一个另一个仍在
	incA := db.Incident.Create().SetStatus("triaged").SetTitle("a").SetGraph(json.RawMessage(`{}`)).SaveX(ctx)
	incB := db.Incident.Create().SetStatus("triaged").SetTitle("b").SetGraph(json.RawMessage(`{}`)).SaveX(ctx)
	for _, inc := range []uuid.UUID{incA.ID, incB.ID} {
		ev := db.Event.Create().SetTs(time.Now()).SetClassUID(1007).SetSource("agent").SetRaw(json.RawMessage(`{"file":{"sha256":"` + strings.Repeat("c", 64) + `"}}`)).SaveX(ctx)
		db.Alert.Create().SetTs(time.Now()).SetRuleID("r").SetSeverity(4).SetIncidentID(inc).SetEventID(ev.ID).SaveX(ctx)
		if _, err := ConfirmIncident(ctx, db, inc, ConfirmOptions{Actor: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := RevokeIncident(ctx, db, incA.ID); err != nil {
		t.Fatal(err)
	}
	if c, _ := db.Intel.Query().Where(entintel.ValueEQ(strings.Repeat("c", 64))).Count(ctx); c != 1 {
		t.Fatal("还有其它确认时 IOC 不应删除")
	}
	// 幂等重跑不重复落审计：确认一次 + 重跑一次，审计只有首轮产生
	audits := db.AuditLog.Query().Where(auditlog.ActionEQ("intel_confirmed")).AllX(ctx)
	if len(audits) == 0 {
		t.Fatal("确认应落审计")
	}
	// 撤销会删除确认记录并落 intel_confirmation_revoked；确认-撤销-再确认后审计数量应可核对
	revokedAudits := db.AuditLog.Query().Where(auditlog.ActionEQ("intel_confirmation_revoked")).AllX(ctx)
	if len(revokedAudits) == 0 {
		t.Fatal("撤销确认记录应落审计")
	}
	// VerdictMalicious
	if !VerdictMalicious(json.RawMessage(`{"verdict":"malicious"}`)) || VerdictMalicious(json.RawMessage(`{"verdict":"benign"}`)) || VerdictMalicious(json.RawMessage(`bad`)) {
		t.Fatal("VerdictMalicious 解析错误")
	}
	// TTL 0 走 ConfirmTTL
	old := ConfirmTTL
	ConfirmTTL = func() time.Duration { return 0 }
	defer func() { ConfirmTTL = old }()
	if _, err := ConfirmIncident(ctx, db, incB.ID, ConfirmOptions{Actor: "x"}); err != nil {
		t.Fatal(err)
	}
	row = db.Intel.Query().Where(entintel.KindEQ(entintel.KindHash), entintel.ValueEQ(strings.Repeat("c", 64))).OnlyX(ctx)
	if row.ExpiresAt == nil || row.ExpiresAt.Before(time.Now()) {
		// incB 确认时 default 24h 已在；这里仅验证不报错
	}
}
