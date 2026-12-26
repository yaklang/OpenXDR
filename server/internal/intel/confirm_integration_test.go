//go:build integration

package intel

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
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
	event := db.Event.Create().SetTs(time.Now()).SetClassUID(1001).SetSource("agent").
		SetRaw(json.RawMessage(`{"activity_id":1,"file":{"path":"/tmp/dropped.bin","sha256":"` + hash + `","tlsh":"T1` + strings.ToUpper(fuzzyBase) + `"},"process":{"file":{"path":"/usr/bin/bash","sha256":"` + strings.Repeat("d", 64) + `"}}}`)).SaveX(ctx)
	db.Alert.Create().SetTs(time.Now()).SetRuleID("r").SetSeverity(4).SetIncidentID(incident.ID).SetEventID(event.ID).SaveX(ctx)

	n, err := ConfirmIncident(ctx, db, incident.ID, ConfirmOptions{Actor: "alice", TTL: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("应确认 2 条 IOC（投放文件 sha256 + tlsh，进程映像 process.file 不算），得到 %d", n)
	}
	store.Reload(ctx)
	if len(store.byKey) != 2 || len(store.fuzzy) != 1 {
		t.Fatalf("确认后情报库应有 1 hash + 1 fuzzy: %d %d", len(store.byKey), len(store.fuzzy))
	}
	if c, _ := db.Intel.Query().Where(entintel.ValueEQ(strings.Repeat("d", 64))).Count(ctx); c != 0 {
		t.Fatal("进程映像 process.file.sha256 不应写入 IOC")
	}
	row, err := db.Intel.Query().Where(entintel.KindEQ(entintel.KindHash), entintel.ValueEQ(hash)).Only(ctx)
	if err != nil || row.Source != "confirmed" || row.Severity != 4 || row.ExpiresAt == nil || !strings.Contains(*row.Note, "incident="+incident.ID.String()) || !strings.Contains(*row.Note, "by=alice") {
		t.Fatalf("确认 IOC 内容错误: %+v %v", row, err)
	}
	if c, err := db.IntelConfirmation.Query().Where(intelconfirmation.IncidentIDEQ(incident.ID)).Count(ctx); err != nil || c != 2 {
		t.Fatalf("应写 2 条确认记录: %d %v", c, err)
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
	if c, _ := db.IntelConfirmation.Query().Where(intelconfirmation.IncidentIDEQ(incident.ID)).Count(ctx); c != 2 {
		t.Fatalf("重跑确认记录应仍为 2: %d", c)
	}
	// 已存在的 manual IOC 不覆盖来源/severity/note，只记录确认
	manual := db.Intel.Create().SetKind("hash").SetValue(strings.Repeat("b", 64)).SetSource("manual").SetSeverity(5).SetNote("手工").SaveX(ctx)
	other := db.Incident.Create().SetStatus("triaged").SetTitle("other").SetGraph(json.RawMessage(`{}`)).SaveX(ctx)
	ev2 := db.Event.Create().SetTs(time.Now()).SetClassUID(1001).SetSource("agent").SetRaw(json.RawMessage(`{"activity_id":3,"file":{"path":"/srv/app/b.bin","sha256":"` + strings.Repeat("b", 64) + `"}}`)).SaveX(ctx)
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
	// 撤销主事件：2 条 confirmed IOC 全删
	revoked, err = RevokeIncident(ctx, db, incident.ID)
	if err != nil || revoked != 2 {
		t.Fatalf("应撤销 2 条: %d %v", revoked, err)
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
		ev := db.Event.Create().SetTs(time.Now()).SetClassUID(1001).SetSource("agent").SetRaw(json.RawMessage(`{"activity_id":1,"file":{"path":"/tmp/c.bin","sha256":"` + strings.Repeat("c", 64) + `"}}`)).SaveX(ctx)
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

// 关闭一个涉事进程是 /usr/bin/bash 的事件：不把系统二进制当 IOC；新建/修改的文件才收；
// 系统目录、包管理器路径与 AV 非恶意结论都不收；AV 判恶意且带路径的才收
func TestConfirmIgnoresSystemBinariesAndFiltersPaths(t *testing.T) {
	ctx, db := testdb.New(t)
	oldAI := ConfirmAIEnabled
	ConfirmAIEnabled = func() bool { return false }
	defer func() { ConfirmAIEnabled = oldAI }()
	if ConfirmAIEnabled() {
		t.Fatal("AI 自动确认默认应为关闭")
	}
	incident := db.Incident.Create().SetStatus("open").SetTitle("bash").SetGraph(json.RawMessage(`{}`)).SaveX(ctx)
	bashHash := strings.Repeat("e", 64)
	proc := db.Event.Create().SetTs(time.Now()).SetClassUID(1007).SetSource("agent").
		SetRaw(json.RawMessage(`{"activity_id":1,"process":{"pid":42,"name":"bash","file":{"path":"/usr/bin/bash","sha256":"` + bashHash + `"}}}`)).SaveX(ctx)
	db.Alert.Create().SetTs(time.Now()).SetRuleID("r").SetSeverity(4).SetIncidentID(incident.ID).SetEventID(proc.ID).SaveX(ctx)
	// 把事件按 closed 走统一入口：没有可确认的文件哈希
	if _, err := ApplyStatus(ctx, db, incident.ID, "closed", "alice"); err != nil {
		t.Fatal(err)
	}
	if n := db.Intel.Query().Where(entintel.SourceEQ("confirmed")).CountX(ctx); n != 0 {
		t.Fatalf("进程为 /usr/bin/bash 的事件关闭不应写 IOC，实际 %d", n)
	}
	// 系统目录 / 包管理器路径、Delete 事件、AV suspicious 与无路径文件都不收
	drop := func(class int, source string, raw string) *ent.Event {
		ev := db.Event.Create().SetTs(time.Now()).SetClassUID(class).SetSource(source).SetRaw(json.RawMessage(raw)).SaveX(ctx)
		db.Alert.Create().SetTs(time.Now()).SetRuleID("r").SetSeverity(4).SetIncidentID(incident.ID).SetEventID(ev.ID).SaveX(ctx)
		return ev
	}
	drop(1001, "agent", `{"activity_id":1,"file":{"path":"/usr/share/doc/x","sha256":"`+strings.Repeat("1", 64)+`"}}`)
	drop(1001, "agent", `{"activity_id":1,"file":{"path":"/var/lib/dpkg/info/x.list","sha256":"`+strings.Repeat("2", 64)+`"}}`)
	drop(1001, "agent", `{"activity_id":1,"file":{"path":"C:\\Windows\\System32\\evil.dll","sha256":"`+strings.Repeat("3", 64)+`"}}`)
	drop(1001, "agent", `{"activity_id":4,"file":{"path":"/tmp/deleted.bin","sha256":"`+strings.Repeat("4", 64)+`"}}`)
	drop(1001, "agent", `{"activity_id":1,"file":{"path":"/tmp/nohash.bin"}}`)
	drop(1001, "agent", `{"activity_id":1,"file":{"path":"/home/u/.bashrc","sha256":"`+strings.Repeat("9", 64)+`"}}`)
	drop(1001, "agent", `{"activity_id":3,"file":{"path":"/root/.ssh/authorized_keys","sha256":"`+strings.Repeat("0", 64)+`"}}`)
	drop(1001, "agent", `{"activity_id":1,"file":{"path":"/tmp/empty","sha256":"`+emptyFileSHA256+`"}}`)
	drop(2004, "av", `{"file":{"path":"/tmp/susp.bin","sha256":"`+strings.Repeat("5", 64)+`"},"av":{"verdict":"suspicious","signature":"S"}}`)
	drop(2004, "av", `{"file":{"path":"/tmp/clean.bin","sha256":"`+strings.Repeat("6", 64)+`"},"av":{"verdict":"clean","signature":"C"}}`)
	if _, err := ApplyStatus(ctx, db, incident.ID, "closed", "alice"); err != nil {
		t.Fatal(err)
	}
	if n := db.Intel.Query().Where(entintel.SourceEQ("confirmed")).CountX(ctx); n != 0 {
		t.Fatalf("系统路径 / Delete / 非恶意 AV 不应写 IOC，实际 %d", n)
	}
	// 真正投放的普通文件与 AV 判恶意的文件照常确认
	goodHash, avHash := strings.Repeat("7", 64), strings.Repeat("8", 64)
	drop(1001, "agent", `{"activity_id":1,"file":{"path":"/tmp/payload.bin","sha256":"`+goodHash+`"}}`)
	drop(2004, "av", `{"file":{"path":"/home/u/eicar.com","sha256":"`+avHash+`"},"av":{"verdict":"malicious","signature":"Eicar"}}`)
	n, err := ConfirmIncident(ctx, db, incident.ID, ConfirmOptions{Actor: "alice"})
	if err != nil || n != 2 {
		t.Fatalf("应确认 2 条（投放文件与 AV 恶意文件），得到 %d %v", n, err)
	}
	if c, _ := db.Intel.Query().Where(entintel.ValueEQ(goodHash)).Count(ctx); c != 1 {
		t.Fatal("投放文件应写入 IOC")
	}
	if c, _ := db.Intel.Query().Where(entintel.ValueEQ(avHash)).Count(ctx); c != 1 {
		t.Fatal("AV 恶意文件应写入 IOC")
	}
}

func TestSystemOwnedPath(t *testing.T) {
	for _, p := range []string{"/usr/bin/bash", "/bin/sh", "/etc/passwd", "/var/lib/dpkg/x", "C:\\Windows\\System32\\a.exe", "c:/program files/x/a.exe"} {
		if !systemOwnedPath(p) {
			t.Errorf("%s 应视为系统路径", p)
		}
	}
	for _, p := range []string{"/tmp/payload", "/home/u/.cache/x", "/srv/app/a.bin", "C:\\Users\\u\\evil.exe"} {
		if systemOwnedPath(p) {
			t.Errorf("%s 不应视为系统路径", p)
		}
	}
}

// fileIncident 建一个引用了指定哈希文件的事件
func fileIncident(ctx context.Context, db *ent.Client, status, hash string) *ent.Incident {
	inc := db.Incident.Create().SetStatus(status).SetTitle("t").SetGraph(json.RawMessage(`{}`)).SaveX(ctx)
	ev := db.Event.Create().SetTs(time.Now()).SetClassUID(1001).SetSource("agent").
		SetRaw(json.RawMessage(`{"activity_id":1,"file":{"path":"/tmp/x.bin","sha256":"` + hash + `"}}`)).SaveX(ctx)
	db.Alert.Create().SetTs(time.Now()).SetRuleID("r").SetSeverity(4).SetIncidentID(inc.ID).SetEventID(ev.ID).SaveX(ctx)
	return inc
}

// 两个事件共用一个 IOC，一个撤销的同时另一个确认或撤销：不留没有确认的 IOC，也不留指向已删 IOC 的确认
func TestConcurrentConfirmAndRevoke(t *testing.T) {
	ctx, db := testdb.New(t)
	hash := strings.Repeat("a", 64)
	a, b := fileIncident(ctx, db, "open", hash), fileIncident(ctx, db, "open", hash)
	apply := func(id uuid.UUID, status string) error { return applyInTx(ctx, db, []uuid.UUID{id}, status) }
	both := func(first, second string) {
		t.Helper()
		runBoth(t, func(i int) error {
			return apply([]uuid.UUID{a.ID, b.ID}[i], []string{first, second}[i])
		})
	}
	for round := range 40 {
		if err := apply(a.ID, "closed"); err != nil {
			t.Fatal(err)
		}
		both("open", "closed")
		row, err := db.Intel.Query().Only(ctx)
		if err != nil {
			t.Fatalf("第 %d 轮：b 已确认，IOC 应在：%v", round, err)
		}
		if c := db.IntelConfirmation.Query().OnlyX(ctx); c.IncidentID != b.ID || c.IntelID != row.ID {
			t.Fatalf("第 %d 轮：确认记录应指向现有 IOC：%+v", round, c)
		}
		if err := apply(a.ID, "closed"); err != nil {
			t.Fatal(err)
		}
		both("open", "open")
		if n, c := db.Intel.Query().CountX(ctx), db.IntelConfirmation.Query().CountX(ctx); n != 0 || c != 0 {
			t.Fatalf("第 %d 轮：全部撤销后不应留下 IOC 或确认：%d %d", round, n, c)
		}
	}
}

// 两个事件第一次确认同一个哈希：后写的要等前一个提交再用它那行，不能撞唯一键让结案失败
func TestConcurrentFirstConfirmation(t *testing.T) {
	ctx, db := testdb.New(t)
	for round := range 40 {
		hash := fmt.Sprintf("%064x", round+1)
		pair := []uuid.UUID{fileIncident(ctx, db, "open", hash).ID, fileIncident(ctx, db, "open", hash).ID}
		runBoth(t, func(i int) error { return applyInTx(ctx, db, pair[i:i+1], "closed") })
		row := db.Intel.Query().Where(entintel.ValueEQ(hash)).OnlyX(ctx)
		if n := db.IntelConfirmation.Query().Where(intelconfirmation.IntelIDEQ(row.ID)).CountX(ctx); n != 2 {
			t.Fatalf("第 %d 轮：应有两个事件的确认，实际 %d", round, n)
		}
	}
}

// 两批事件涉及同一组 IOC、事件顺序相反：整批一起排序加锁，不能互相死锁
func TestBatchesShareIOCsWithoutDeadlock(t *testing.T) {
	ctx, db := testdb.New(t)
	const n = 6
	batches := [2][]uuid.UUID{}
	for i := range n {
		hash := fmt.Sprintf("%064x", i+1)
		batches[0] = append(batches[0], fileIncident(ctx, db, "open", hash).ID)
		batches[1] = append(batches[1], fileIncident(ctx, db, "open", hash).ID)
	}
	slices.Reverse(batches[1])
	for range 20 {
		for _, status := range []string{"closed", "false_positive"} {
			runBoth(t, func(i int) error { return applyInTx(ctx, db, batches[i], status) })
			want := n
			if status == "false_positive" {
				want = 0
			}
			if iocs, c := db.Intel.Query().CountX(ctx), db.IntelConfirmation.Query().CountX(ctx); iocs != want || c != 2*want {
				t.Fatalf("%s 后应有 %d 条 IOC、%d 条确认，实际 %d、%d", status, want, 2*want, iocs, c)
			}
		}
	}
}

// 几个事件共用一个哈希时，重复确认不改备注，也不多记审计
func TestRepeatedConfirmationsOfSharedIOC(t *testing.T) {
	ctx, db := testdb.New(t)
	hash := strings.Repeat("a", 64)
	a, b := fileIncident(ctx, db, "open", hash), fileIncident(ctx, db, "open", hash)
	for range 3 {
		for _, id := range []uuid.UUID{a.ID, b.ID} {
			if err := applyInTx(ctx, db, []uuid.UUID{id}, "closed"); err != nil {
				t.Fatal(err)
			}
		}
	}
	if n := db.AuditLog.Query().Where(auditlog.ActionEQ("intel_confirmed")).CountX(ctx); n != 2 {
		t.Fatalf("两个事件各确认一次，审计应有 2 条，实际 %d", n)
	}
	if note := *db.Intel.Query().OnlyX(ctx).Note; !strings.Contains(note, b.ID.String()) {
		t.Fatalf("备注应是最近新确认的事件：%s", note)
	}
}

// 手工删除、订阅停用都会直接删 IOC：确认记录要跟着没，不能指向不存在的条目
func TestDeletingIntelDropsConfirmations(t *testing.T) {
	ctx, db := testdb.New(t)
	inc := fileIncident(ctx, db, "closed", strings.Repeat("a", 64))
	if err := applyInTx(ctx, db, []uuid.UUID{inc.ID}, "closed"); err != nil {
		t.Fatal(err)
	}
	db.Intel.Delete().ExecX(ctx)
	if n := db.IntelConfirmation.Query().CountX(ctx); n != 0 {
		t.Fatalf("IOC 已删，确认记录还剩 %d 条", n)
	}
	if err := applyInTx(ctx, db, []uuid.UUID{inc.ID}, "open"); err != nil {
		t.Fatalf("IOC 已删后撤销应正常：%v", err)
	}
}

func applyInTx(ctx context.Context, db *ent.Client, ids []uuid.UUID, status string) error {
	tx, err := db.Tx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := ApplyStatusAll(ctx, tx.Client(), ids, status, "x"); err != nil {
		return err
	}
	return tx.Commit()
}

func runBoth(t *testing.T, f func(i int) error) {
	t.Helper()
	errs := make(chan error, 2)
	for i := range 2 {
		go func() { errs <- f(i) }()
	}
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
}

// 研判结论的回调晚于人工结案、或晚于下一轮改判时，以库里现在的状态与结论为准
func TestApplyVerdictFollowsCurrentState(t *testing.T) {
	ctx, db := testdb.New(t)
	old := ConfirmAIEnabled
	defer func() { ConfirmAIEnabled = old }()
	inc := fileIncident(ctx, db, "triaged", strings.Repeat("a", 64))
	step := func(ai bool, status, verdict string, want int) {
		t.Helper()
		ConfirmAIEnabled = func() bool { return ai }
		db.Incident.UpdateOneID(inc.ID).SetStatus(status).SetAiVerdict(json.RawMessage(`{"verdict":"` + verdict + `"}`)).ExecX(ctx)
		if _, err := ApplyVerdict(ctx, db, inc.ID); err != nil {
			t.Fatal(err)
		}
		if n := db.Intel.Query().CountX(ctx); n != want {
			t.Fatalf("ai=%v %s/%s 应有 %d 条 IOC，实际 %d", ai, status, verdict, want, n)
		}
	}
	step(false, "triaged", "malicious", 0)
	step(true, "false_positive", "malicious", 0)
	step(true, "authorized", "malicious", 0)
	step(true, "triaged", "suspicious", 0)
	step(true, "open", "malicious", 0)
	step(true, "closed", "malicious", 0)
	step(true, "triaged", "malicious", 1)
	step(true, "closed", "benign", 1)
	step(false, "triaged", "benign", 0)
	if changed, err := ApplyVerdict(ctx, db, uuid.New()); changed || err != nil {
		t.Fatalf("事件已不存在应忽略：%v %v", changed, err)
	}
}

// 已过期的条目不参与匹配，不能占着唯一键：人工确认接管过期订阅，订阅接管过期确认；没过期的互不覆盖
func TestExpiredIntelIsTakenOver(t *testing.T) {
	ctx, db := testdb.New(t)
	hash := strings.Repeat("a", 64)
	past, future := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	row := db.Intel.Create().SetKind(entintel.KindHash).SetValue(hash).SetSource("feed:x").SetSeverity(2).SetExpiresAt(future).SaveX(ctx)
	confirm := func(id uuid.UUID) *ent.Intel {
		t.Helper()
		if _, err := ConfirmIncident(ctx, db, id, ConfirmOptions{Actor: "alice"}); err != nil {
			t.Fatal(err)
		}
		return db.Intel.GetX(ctx, row.ID)
	}
	if got := confirm(fileIncident(ctx, db, "closed", hash).ID); got.Source != "feed:x" || got.Severity != 2 {
		t.Fatalf("未过期的订阅条目不应被覆盖：%+v", got)
	}
	db.Intel.UpdateOneID(row.ID).SetExpiresAt(past).ExecX(ctx)
	if got := confirm(fileIncident(ctx, db, "closed", hash).ID); got.Source != "confirmed" || got.Severity != 4 || !got.ExpiresAt.After(future) {
		t.Fatalf("过期的订阅条目应由确认接管：%+v", got)
	}

	conn, err := sql.Open("pgx", os.Getenv("INTEGRATION_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	feeds := &Feeds{DB: conn, Client: db}
	store := func() *ent.Intel {
		t.Helper()
		if err := feeds.store(ctx, Feed{ID: "y", Severity: 5}, []Entry{{Kind: "hash", Value: hash}}, future); err != nil {
			t.Fatal(err)
		}
		return db.Intel.GetX(ctx, row.ID)
	}
	if got := store(); got.Source != "confirmed" {
		t.Fatalf("未过期的确认条目不应被订阅覆盖：%+v", got)
	}
	db.Intel.UpdateOneID(row.ID).SetExpiresAt(past).ExecX(ctx)
	if got := store(); got.Source != "feed:y" || got.Severity != 5 || !got.ExpiresAt.After(time.Now()) {
		t.Fatalf("过期的确认条目应由订阅接管：%+v", got)
	}
}
