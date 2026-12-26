//go:build integration

package upload

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/approval"
	"openxdr/server/ent/asset"
	"openxdr/server/ent/containment"
	"openxdr/server/ent/decoydeployment"
	"openxdr/server/ent/schema"
	"openxdr/server/ent/standingrulerun"
	"openxdr/server/ent/zone"
	"openxdr/server/internal/eventpart"
	"openxdr/server/internal/sigma"
	"openxdr/server/internal/telemetry/payload"
	"openxdr/server/internal/testdb"
)

// yesterdayUTC 返回最近一个完整 UTC 日。
func yesterdayUTC() time.Time {
	now := time.Now().UTC()
	return time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, -1)
}

// setupCollectFixture 准备昨日数据并返回启用全部层的服务与盐。
func setupCollectFixture(t *testing.T) (*Service, *Store, context.Context, time.Time) {
	t.Helper()
	ctx, client := testdb.New(t)
	sqlDB := openTestSQL(t)
	if err := EnsureSchema(ctx, sqlDB); err != nil {
		t.Fatal(err)
	}
	day := yesterdayUTC()
	if _, err := eventpart.EnsureDays(ctx, sqlDB, eventpart.Parent, day.AddDate(0, 0, -6), 6); err != nil {
		t.Fatal(err)
	}
	seedYesterday(t, ctx, client, day)

	store := NewStore(client, testVault(t), testEndpoint, false)
	allTiers := make([]string, 0, len(payload.Tiers))
	for _, d := range payload.Tiers {
		allTiers = append(allTiers, d.Key)
	}
	if _, err := store.Save(ctx, Update{Enabled: true, Tiers: allTiers, Actor: "admin"}); err != nil {
		t.Fatal(err)
	}
	svc := NewService(store, sqlDB, testSources())
	svc.src.Rules = sigma.LoadDir(t.TempDir())
	return svc, store, ctx, day
}

// seedYesterday 插入覆盖各层与样本的数据。
func seedYesterday(t *testing.T, ctx context.Context, client *ent.Client, day time.Time) {
	t.Helper()
	at := func(h, m int) time.Time { return day.Add(time.Duration(h)*time.Hour + time.Duration(m)*time.Minute) }

	group := client.Group.Create().SetName("g1").SaveX(ctx)
	client.User.Create().SetUsername("admin").SetPasswordHash("x").SetRole("admin").SaveX(ctx)
	client.Zone.Create().SetGroupID(group.ID).SetName("z1").SetKind(zone.KindInternal).SaveX(ctx)

	// 两台资产：一台 linux/生产在线，一台 windows/实验、失联、退役?（保持未退役，测试 silent 计数）
	collectorHealth := `{"receivedAt":"` + at(12, 0).Format(time.RFC3339) + `","reportedUnixMs":` +
		fmt.Sprint(at(12, 0).UnixMilli()) + `,"droppedEvents":0,"writeBlocked":true,"capabilities":{
		"process":{"path":"ebpf","state":"degraded","reason":"持续 5 分钟收不到进程事件，自检进程也没被看到","rebuilds":2,"recoveries":1},
		"files":{"path":"fanotify","state":"active","reason":"","rebuilds":0,"recoveries":0},
		"dns":{"path":"afpacket","state":"unavailable","reason":"权限不足","rebuilds":0,"recoveries":0}}}`
	sensorHealth := `{"backend":"afpacket","workers":4,"workersAlive":3,"kernelDrops":2,"queueDrops":1,"tlsBudgetExhausted":5,"capabilities":{"capture":{"path":"afpacket:eth0","state":"degraded"}}}`
	a1 := client.Asset.Create().
		SetHostname("web-prod-01.corp.example.com").SetOs("linux").SetResponseTier(asset.ResponseTierProduction).
		SetAgentVersion("v0.7.0").SetCollectorHealth(json.RawMessage(collectorHealth)).
		SetSensorVersion("v0.7.0").SetSensorSeen(at(12, 0)).SetSensorHealth(json.RawMessage(sensorHealth)).
		SetSensorProblem("sensor:capture:degraded").SetGroupID(group.ID).SaveX(ctx)
	client.Asset.Create().
		SetHostname("win-01").SetOs("windows").SetResponseTier(asset.ResponseTierLab).
		SetAgentVersion("v0.7.0").SetSilentSince(at(11, 0)).SetHealthProblem("cap:process:degraded|clock_skew").
		SetHealthDroppedAt(at(11, 0)).SetGroupID(group.ID).SaveX(ctx)
	client.Asset.Create().
		SetHostname("retired-01").SetOs("linux").SetRetiredAt(at(1, 0)).SetGroupID(group.ID).SaveX(ctx)

	// 事件：1007 进程 2 条（含明文实体供金丝雀检查），4003 DNS 1 条，其余 9 类各 1 条
	procRaw := `{"activity_id":1,"process":{"pid":42,"name":"myworker","cmd_line":"myworker --token abc","file":{"path":"/home/alice/bin/myworker","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"parent_process":{"pid":1,"name":"systemd"}},"container":{"runtime":"docker","name":"web"},"login_session":{"user":"alice","src_ip":"10.20.30.40","auth_method":"publickey","key_fp":"SHA256:abc"},"platform_command":{"uid":"u-1"}}`
	eProc1 := client.Event.Create().SetTs(at(1, 0)).SetClassUID(1007).SetSource("agent").SetAssetID(a1.ID).
		SetRaw(json.RawMessage(procRaw)).SetUsername("alice").SaveX(ctx)
	client.Event.Create().SetTs(at(1, 5)).SetClassUID(1007).SetSource("agent").SetAssetID(a1.ID).
		SetRaw(json.RawMessage(`{"process":{"pid":7,"name":"python3","cmd_line":"python3 -m http.server","file":{"path":"/usr/bin/python3"}}}`)).SaveX(ctx)
	dnsRaw := `{"activity_id":1,"query":{"hostname":"evil.example.com","type":"A","rcode_id":0},"answers":[{"type":"A","ip":"10.20.30.40","rdata":"evil.example.com","ttl":60}],"src_endpoint":{"ip":"10.20.30.40","port":55555},"dst_endpoint":{"ip":"8.8.8.8","port":53},"process":{"pid":42,"name":"curl","file":{"path":"/usr/bin/curl"}}}`
	client.Event.Create().SetTs(at(1, 10)).SetClassUID(4003).SetSource("sensor").SetAssetID(a1.ID).SetRaw(json.RawMessage(dnsRaw)).SaveX(ctx)
	// 其余 class_uid 各一条，用于 eventRaw 覆盖 11 类
	otherRaw := map[int]string{
		1001:   `{"activity_id":1,"file":{"path":"/etc/shadow","extra":"drop"},"process":{"name":"bash"},"container":{"runtime":"docker","name":"web"}}`,
		1005:   `{"activity_id":1,"module":{"file":{"path":"/lib/modules/x.ko","name":"x.ko"}}}`,
		2004:   `{"activity_id":1,"src_endpoint":{"ip":"10.20.30.40","port":1234},"dst_endpoint":{"ip":"8.8.8.8","port":80},"suricata":{"event_type":"alert","alert":{"gid":1,"signature_id":2001,"rev":1,"severity":3,"signature":"ET TEST"}}}`,
		3002:   `{"activity_id":1,"event_id":4624,"status_id":1,"user":{"name":"alice","domain":"CORP"},"src_endpoint":{"ip":"10.20.30.40","port":22},"login_session":{"user":"alice","src_ip":"10.20.30.40","auth_method":"password"}}`,
		4001:   `{"activity_id":1,"connection_info":{"direction":"outbound","protocol_name":"tcp"},"src_endpoint":{"ip":"10.20.30.40","port":55555},"dst_endpoint":{"ip":"8.8.8.8","port":443,"hostname":"evil.example.com"},"process":{"pid":42,"name":"curl","file":{"path":"/usr/bin/curl"}},"tls":{"sni":"evil.example.com","ja3_hash":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},"http_request":{"hostname":"evil.example.com","url":{"path":"/home/alice/x"}}}`,
		5001:   `{"activity_id":1,"device":{"os":"linux","listening":[{"proto":"tcp","addr":"10.20.30.40","port":22,"process":{"pid":1,"name":"sshd"}}],"cloud":{"provider":"aws","region":"us-east-1","instance_id":"i-123","public_ip":"8.8.8.8"},"local_accounts":{"version":1,"source":"etc","state":"ok","items":[{"name":"alice","uid":1000,"gid":1000,"shell":"/bin/bash"}]},"containers":[{"runtime":"docker","uid":"1","name":"web"}]}}`,
		5020:   `{"activity_id":1,"os":{"id":"ubuntu","version_id":"22.04"},"manager":"dpkg","packages":[["openssl","3.0.2","dpkg","3.0.2"],["curl","7.81","dpkg","7.81"]]}`,
		201002: `{"activity_id":1,"reg_key":{"path":"HKLM\\Software\\Run"},"reg_value":{"data":"/home/alice/x","prev_data":"","changed":true},"user":{"uid":"S-1-5-21-1-2-3-500","name":"alice"}}`,
		100001: `{"activity_id":1,"severity_id":4,"message":"user alice logged in from 10.20.30.40","metadata":{"product":{"name":"sshd"},"log_name":"auth"},"actor":{"process":{"pid":1234}},"device":{"hostname":"web-prod-01.corp.example.com"},"facility":"auth","src_endpoint":{"ip":"10.20.30.40"},"audit":{"type":1300,"arch":"x86_64","syscall":44,"success":true,"pid":1234,"ppid":1,"uid":1000,"gid":1000,"exe":"/usr/sbin/sshd","comm":"sshd","key":"login","res":"success"}}`,
	}
	for uid, raw := range otherRaw {
		client.Event.Create().SetTs(at(2, uid%60)).SetClassUID(uid).SetSource("agent").SetAssetID(a1.ID).SetRaw(json.RawMessage(raw)).SaveX(ctx)
	}

	// 事件（incidents）：一个 closed（AI 判良性，人工结案→missed）、一个 false_positive（AI 判恶意→false_alarm）
	incClosed := client.Incident.Create().SetCreatedAt(at(3, 0)).SetStatus("closed").SetTitle("inc closed").SetGraph(json.RawMessage(`{}`)).
		SetResolvedBy("alice").SetResolvedAt(at(4, 0)).SetTriagedAt(at(3, 30)).
		SetAiVerdict(json.RawMessage(`{"verdict":"benign","confidence":80,"model":"m-triage","summary":"looks benign","kill_chain":["step1"],"response_tier":"observe","action_codes":["monitor"],"rule_ids":["xdr:beacon"]}`)).
		SaveX(ctx)
	incFP := client.Incident.Create().SetCreatedAt(at(5, 0)).SetStatus("false_positive").SetTitle("inc fp").SetGraph(json.RawMessage(`{}`)).
		SetResolvedBy("alice").SetResolvedAt(at(6, 0)).SetTriagedAt(at(5, 30)).
		SetAiVerdict(json.RawMessage(`{"verdict":"malicious","confidence":55,"model":"m-triage","summary":"looks bad","kill_chain":["step1","step2"],"response_tier":"contain","action_codes":["verify_source"],"rule_ids":["xdr:beacon"]}`)).
		SaveX(ctx)
	// 告警：xdr:beacon 2 条（dedup 合计 4），情报 1 条（intel:domain:evil.example.com）
	client.Alert.Create().SetTs(at(1, 0)).SetRuleID("xdr:beacon").SetSeverity(4).SetAssetID(a1.ID).SetEventID(eProc1.ID).
		SetCount(3).SetIncidentID(incClosed.ID).SetDetail("alert detail for alice at /home/alice/bin/myworker from 10.20.30.40").SaveX(ctx)
	client.Alert.Create().SetTs(at(1, 5)).SetRuleID("xdr:beacon").SetSeverity(4).SetAssetID(a1.ID).
		SetCount(1).SetIncidentID(incFP.ID).SetDetail("second alert").SaveX(ctx)
	client.Alert.Create().SetTs(at(2, 0)).SetRuleID("intel:domain:evil.example.com").SetSeverity(5).SetAssetID(a1.ID).
		SetCount(1).SetDetail("intel alert evil.example.com").SaveX(ctx)

	// 研判运行与修订
	client.TriageRun.Create().SetIncidentID(incClosed.ID).SetStartedAt(at(3, 10)).SetFinishedAt(at(3, 11)).
		SetTrigger("initial").SetStatus("succeeded").SetModel("m-triage").SetDurationMs(1500).SetModelMs(1200).SetToolMs(300).
		SetModelCalls(2).SetToolCalls(1).SetToolErrors(0).SetInputTokens(12000).SetOutputTokens(2000).
		SetToolDetails([]map[string]any{{"tool": "query_events", "failed": false, "truncated": true}, {"tool": "bogus", "failed": true},
			{"tool": "query_traffic", "failed": true, "alert_id": "leak-alert", "view": "leak-view", "result": "leak-result", "reason": "leak-reason"}}).SaveX(ctx)
	client.TriageRun.Create().SetIncidentID(incFP.ID).SetStartedAt(at(5, 10)).SetFinishedAt(at(5, 11)).
		SetTrigger("evidence").SetStatus("failed").SetModel("m-triage").SetErrorCode("inference_timeout").SetDurationMs(500).SaveX(ctx)
	client.VerdictRevision.Create().SetIncidentID(incClosed.ID).SetRevisionNo(1).SetSource("triage").SetActor("m-triage").
		SetVerdict("benign").SetConfidence(80).SetSummary("sum1").SetVerdictJSON(json.RawMessage(`{"model":"m-triage"}`)).
		SetChangeSummary("changed from suspicious").SetCreatedAt(at(3, 20)).SaveX(ctx)

	// 抑制、可信来源、待办
	client.Suppression.Create().SetRuleID("xdr:beacon").SetCreatedBy("fp-stats").SetStatus("active").SetMatchedCount(7).
		SetReason("repeated benign at /home/alice").SetCreatedAt(at(7, 0)).SetReviewedBy("ai-reviewer").SaveX(ctx)
	client.TrustedSource.Create().SetGroupID(group.ID).SetName("ts1").SetCreatedBy("auto").SetExpiresAt(at(20, 0)).
		SetOrigin("auto").SetMatchedCount(3).SetCreatedAt(at(8, 0)).SaveX(ctx)
	client.Finding.Create().SetGroupID(group.ID).SetAssetID(a1.ID).SetKey("k1").SetTitle("finding title").
		SetDetail("detail /home/alice").SetSeverity("high").SetStatus("open").SetWorkOwner("ai").
		SetFirstSeen(at(9, 0)).SetLastSeen(at(9, 0)).SaveX(ctx)

	// 指令、审批、遏制、常设规矩、待办问题、任务、会话、集成、诱饵
	ec := int32(0)
	client.Command.Create().SetCreatedAt(at(10, 0)).SetKind("exec").SetStatus("succeeded").SetAssetID(a1.ID).
		SetIssuedBy("standing-rule:r1").SetCmd("curl -s --max-time 5 https://evil.example.com/x").SetExitCode(ec).
		SetStdout("output from /home/alice").SetStderr("").SetTruncated(false).SaveX(ctx)
	client.Approval.Create().SetCreatedAt(at(10, 1)).SetGroupID(group.ID).SetAssetID(a1.ID).SetRequestedBy("alice").
		SetOrigin(approval.OriginAi).SetCmd("rm /tmp/x").SetTimeoutMs(1000).SetStatus(approval.StatusConsumed).
		SetExpiresAt(at(10, 2)).SetDecidedBy("ai-reviewer").SetDecidedAt(at(10, 1)).SaveX(ctx)
	client.Containment.Create().SetCreatedAt(at(10, 2)).SetAssetID(a1.ID).SetKind("isolate_host").SetKey("k").
		SetSignal("s").SetAlertID(uuid.New()).SetRole(containment.RoleHost).SetState(containment.StateExecuted).
		SetReason("r").SetDecidedBy("auto").SetReviews(1).SaveX(ctx)
	client.StandingRuleRun.Create().SetCreatedAt(at(10, 3)).SetRuleID(uuid.New()).SetGroupID(group.ID).SetAssetID(a1.ID).
		SetTier("auto").SetStatus(standingrulerun.StatusSucceeded).SetHitSummary("hit").SaveX(ctx)
	client.Question.Create().SetCreatedAt(at(10, 4)).SetKind("owner").SetSubjectKind("domain").SetSubject("evil.example.com").
		SetCreatedBy("system").SetStatus("answered").SetAnsweredBy("admin").
		SetAnswer(&schema.QuestionAnswer{Choice: "claim", Holder: "alice", Content: "ops domain"}).SaveX(ctx)
	client.TaskRun.Create().SetStartedAt(at(10, 5)).SetTaskID("daily").SetGroupID(group.ID).SetStatus("succeeded").SaveX(ctx)
	client.AgentSession.Create().SetCreatedAt(at(10, 6)).SetKind("chat").SetGroupID(group.ID).SetInitiator("alice").
		SetModel("m-pi").SetStatus("succeeded").SaveX(ctx)
	integ := client.Integration.Create().SetName("i1").SetPurpose("p").SetOwnerID(uuid.New()).SetEnabled(true).
		SetScopes([]string{"read"}).SaveX(ctx)
	sub := client.IntegrationSubscription.Create().SetIntegrationID(integ.ID).SetName("s1").SetURL("https://hook.example/x").
		SetGroupIds([]string{group.ID.String()}).SetKinds([]string{"alert"}).SetEnabled(true).SetPeriods([]schema.SubscriptionPeriod{}).
		SetSecret([]byte("s")).SetKeyID("k").SaveX(ctx)
	deliv := client.IntegrationDelivery.Create().SetSubscriptionID(sub.ID).SetEventID(uuid.New()).SetStatus("dead").
		SetCreatedAt(at(10, 7)).SetTargetURL("https://hook.example/x").SetTargetVersion(1).SetSecret([]byte("s")).SetKeyID("k").SaveX(ctx)
	client.IntegrationAttempt.Create().SetDeliveryID(deliv.ID).SetStartedAt(at(10, 7)).SetEndedAt(at(10, 8)).
		SetHTTPStatus(500).SetResult("dead").SetLeaseGeneration(1).SaveX(ctx)
	client.DecoyDeployment.Create().SetAssetID(a1.ID).SetProfile("p").SetTemplate("t").SetPort(2222).SetCreatedBy("alice").
		SetCreatedAt(at(10, 9)).SetKind(decoydeployment.KindSSH).SetStatus(decoydeployment.StatusRegistered).
		SetInstallState(decoydeployment.InstallStateInstalled).SaveX(ctx)

	// AI 用量
	client.AIUsage.Create().SetTs(at(11, 0)).SetFeature("triage").SetModel("m-triage").SetInput(20000).SetOutput(3000).
		SetCacheRead(100).SetCacheWrite(50).SetReasoning(10).SetCalls(4).SaveX(ctx)
	client.AIUsage.Create().SetTs(at(11, 5)).SetFeature("weird").SetModel("m-other").SetInput(10).SetOutput(5).SetCalls(1).SaveX(ctx)

	// 审计日志：结案复核、AI 审批、硬拒绝、exec 闸门、修复动作
	logAudit := func(ts time.Time, user, action, target, detail string) {
		client.AuditLog.Create().SetTs(ts).SetUsername(user).SetAction(action).SetTarget(target).SetDetail(detail).SetRemoteAddr("").SaveX(ctx)
	}
	logAudit(at(12, 0), "system", "incident_closure_ai_reviewed", incClosed.ID.String(),
		"approved=true mechanism=ai_review model=m-triage decision={}")
	logAudit(at(12, 1), "system", "incident_closure_ai_reviewed", incFP.ID.String(),
		"approved=false mechanism=ops_session model=m-triage decision={} rejected=理由没有引用会话的钥匙事实编号")
	logAudit(at(12, 2), "ai-reviewer", "approval_ai_reviewed", uuid.NewString(), "approved: safe")
	logAudit(at(12, 3), "ai-reviewer", "approval_ai_reviewed", uuid.NewString(), "rejected: 审计员评审失败：timeout")
	logAudit(at(12, 4), "system", "exec_requested", a1.ID.String(), "origin=ai group=g1 cmd=reboot")
	logAudit(at(12, 5), "system", "exec_issued", a1.ID.String(), "id pending")
	logAudit(at(12, 6), "system", "exec_denied", a1.ID.String(), "这条命令属于平台硬拒绝的操作（关机或重启），不执行也不送审计；不要换写法重试")
	logAudit(at(12, 7), "system", "repair_action_issued", a1.ID.String(), "ok")
}

func TestCollectAllTiers(t *testing.T) {
	svc, store, ctx, day := setupCollectFixture(t)
	dayStr := day.Format("2006-01-02")
	p, err := svc.Preview(ctx, nil)
	if err != nil {
		t.Fatalf("预览全部层失败: %v", err)
	}
	if p.Window.From != dayStr || p.Window.To != dayStr {
		t.Fatalf("窗口应为昨日: %+v", p.Window)
	}
	if len(p.Consent.Tiers) != len(payload.Tiers) {
		t.Fatalf("应包含全部 7 层: %v", p.Consent.Tiers)
	}
	if p.Tiers.Profile == nil || p.Tiers.Detection == nil || p.Tiers.Response == nil || p.Tiers.Collection == nil ||
		p.Tiers.AIUsage == nil || p.Tiers.StructuredSamples == nil || p.Tiers.TextSamples == nil {
		t.Fatalf("7 层载荷都应非空: %+v", p.Tiers)
	}
	if errs := payload.Validate(p, nil); len(errs) > 0 {
		t.Fatalf("载荷校验失败: %v", errs)
	}
	// 研判的工具明细只上报名称与成败，查了哪条告警、结果如何都不带
	if strings.Contains(mustJSON(t, p), "leak-") {
		t.Error("载荷带出了 query_traffic 的执行明细")
	}
	// 盐确实参与假名：解开的盐非空
	salt, err := store.Salt(ctx)
	if err != nil || len(salt) != 32 {
		t.Fatalf("盐应可用: %v", err)
	}

	// profile：资产数分桶、规则目录、AI 模型名原样、保留天数
	prof := p.Tiers.Profile
	if prof.Inventory.AssetsTotal != "2-10" {
		t.Errorf("assetsTotal 分桶不对: %q", prof.Inventory.AssetsTotal)
	}
	if prof.Inventory.AssetOS["linux"] != "1" || prof.Inventory.AssetOS["windows"] != "1" {
		t.Errorf("assetOS 不对: %v", prof.Inventory.AssetOS)
	}
	if prof.Inventory.AssetTiers["production"] != "1" || prof.Inventory.AssetTiers["lab"] != "1" {
		t.Errorf("assetTiers 不对: %v", prof.Inventory.AssetTiers)
	}
	if prof.Inventory.AgentVersions["v0.7.0"] != "2-10" {
		t.Errorf("agentVersions 不对: %v", prof.Inventory.AgentVersions)
	}
	if prof.Scale.EventRetentionDays != 30 || prof.AI.TriageModel != "m-triage" || prof.AI.PiModel != "m-pi" {
		t.Errorf("画像字段不对: %+v %+v", prof.Scale, prof.AI)
	}
	if prof.Features.ResponseEnabled != true || prof.Features.ContainmentScope != "production" {
		t.Errorf("功能开关不对: %+v", prof.Features)
	}
	if prof.Features.NotifyEnabled != true || prof.Features.NotifyFormat != "dingtalk" {
		t.Errorf("通知开关不对: %+v", prof.Features)
	}

	// detection：漏斗、规则、研判、准确率
	det := p.Tiers.Detection
	if len(det.Funnel) != 1 || det.Funnel[0].Day != dayStr {
		t.Fatalf("漏斗应一行昨日: %+v", det.Funnel)
	}
	if det.Funnel[0].EventsByClass["1007"] != "2-10" || det.Funnel[0].EventsByClass["4003"] != "1" {
		t.Errorf("eventsByClass 不对: %v", det.Funnel[0].EventsByClass)
	}
	if det.Funnel[0].AlertsRaw != "2-10" || det.Funnel[0].AlertsDedup != "2-10" {
		t.Errorf("告警计数不对: raw=%s dedup=%s", det.Funnel[0].AlertsRaw, det.Funnel[0].AlertsDedup)
	}
	if det.Funnel[0].IncidentsClosed != "1" || det.Funnel[0].IncidentsFalsePositive != "1" {
		t.Errorf("incident 结案计数不对: %+v", det.Funnel[0])
	}
	ruleIDs := map[string]payload.RuleRow{}
	for _, r := range det.Rules {
		ruleIDs[r.RuleID] = r
	}
	// 情报规则去 IOC 值
	if _, ok := ruleIDs["intel:domain"]; !ok {
		t.Errorf("情报规则应归一化为 intel:domain: %v", det.Rules)
	}
	if _, ok := ruleIDs["xdr:beacon"]; !ok {
		t.Errorf("合成规则应原样: %v", det.Rules)
	}
	if r := ruleIDs["xdr:beacon"]; r.RuleKind != "synthetic" || r.Severity != 4 {
		t.Errorf("合成规则类别/级别不对: %+v", r)
	}
	if len(det.TriageRuns) == 0 || det.TriageRuns[0].Model != "m-triage" {
		t.Errorf("研判运行聚合不对: %+v", det.TriageRuns)
	}
	if len(det.TriageTools) == 0 {
		t.Errorf("工具聚合应有数据")
	}
	if len(det.Accuracy) < 1 {
		t.Errorf("准确率应有 total 行")
	}
	var totalAcc *payload.AccuracyRow
	for i := range det.Accuracy {
		if det.Accuracy[i].Scope == "total" {
			totalAcc = &det.Accuracy[i]
		}
	}
	if totalAcc == nil || totalAcc.Reviewed != "2-10" || totalAcc.Missed != "1" {
		t.Errorf("准确率 total 不对: %+v", totalAcc)
	}
	if len(det.ClosureReview) == 0 {
		t.Errorf("结案复核应有数据")
	}

	// response：指令、审批、AI 审计、硬拒绝、遏制、问题、任务、集成、诱饵
	resp := p.Tiers.Response
	if len(resp.Commands) == 0 || len(resp.Approvals) == 0 || len(resp.HardDeny) == 0 || len(resp.AIReviews) == 0 {
		t.Errorf("响应层块缺失: cmds=%d appr=%d deny=%d ai=%d", len(resp.Commands), len(resp.Approvals), len(resp.HardDeny), len(resp.AIReviews))
	}
	if resp.ContainmentStatus == nil || resp.ContainmentStatus.Day != dayStr {
		t.Errorf("遏制状态应有")
	}
	if len(resp.Questions) == 0 || len(resp.Tasks) == 0 || len(resp.Sessions) == 0 || len(resp.Deception) == 0 {
		t.Errorf("响应层其余块缺失: q=%d t=%d s=%d d=%d", len(resp.Questions), len(resp.Tasks), len(resp.Sessions), len(resp.Deception))
	}

	// collection：能力、sensor、liveness、ingest
	col := p.Tiers.Collection
	if len(col.Capabilities) == 0 {
		t.Errorf("采集能力应有数据")
	}
	if col.Liveness.Day != dayStr || col.Liveness.AssetsSilent != "1" {
		t.Errorf("liveness 不对: %+v", col.Liveness)
	}
	if col.Ingest.Processed != "101-1000" || col.Ingest.DroppedEvents != "2-10" {
		t.Errorf("ingest 分桶不对: %+v", col.Ingest)
	}

	// ai_usage：白名单外归 other、模型名原样
	if len(p.Tiers.AIUsage) == 0 {
		t.Errorf("ai_usage 应有数据")
	}
	foundOther := false
	for _, r := range p.Tiers.AIUsage {
		if r.Model == "m-triage" && r.Day == dayStr {
			foundOther = true
		}
		if r.Feature == "weird" {
			t.Errorf("未知 feature 应归 other")
		}
	}
	if !foundOther {
		t.Errorf("ai_usage 缺 m-triage 行: %+v", p.Tiers.AIUsage)
	}

	// structured_samples：告警特征假名、结论、命令形状
	ss := p.Tiers.StructuredSamples
	if len(ss.AlertFeatures) == 0 || len(ss.VerdictSamples) == 0 || len(ss.CommandSamples) == 0 {
		t.Errorf("结构化样本缺失: af=%d vs=%d cs=%d", len(ss.AlertFeatures), len(ss.VerdictSamples), len(ss.CommandSamples))
	}
	for _, a := range ss.AlertFeatures {
		if strings.Contains(a.Process.Name, "python") {
			t.Errorf("非白名单进程名应假名化: %q", a.Process.Name)
		}
		if a.MatchedFields == nil || len(a.MatchedFields) > 8 {
			t.Errorf("matchedFields 不对: %v", a.MatchedFields)
		}
	}

	// text_samples：11 类 eventRaw、清洗后无明文
	ts := p.Tiers.TextSamples
	if len(ts.EventRaw) == 0 || len(ts.AlertText) == 0 || len(ts.VerdictText) == 0 {
		t.Errorf("文本样本缺失: er=%d at=%d vt=%d", len(ts.EventRaw), len(ts.AlertText), len(ts.VerdictText))
	}
	seenClass := map[int]bool{}
	for _, e := range ts.EventRaw {
		seenClass[e.ClassUID] = true
	}
	for _, uid := range allClassUIDs {
		if !seenClass[uid] {
			t.Errorf("eventRaw 应覆盖 class_uid %d", uid)
		}
	}
	// 金丝雀：样本里不得出现明文主机名/用户名/IP/路径
	raw := mustJSON(t, ts)
	rawSS := mustJSON(t, ss)
	for _, secret := range []string{"web-prod-01", "alice", "10.20.30.40", "evil.example.com", "/home/alice", "/etc/shadow"} {
		if strings.Contains(raw, secret) || strings.Contains(rawSS, secret) {
			t.Errorf("样本泄漏明文 %q", secret)
		}
	}
	// 每个 eventRaw 单条应可再通过自检
	for _, e := range ts.EventRaw {
		if hits := payload.SelfScan(e.RawScrubbed); len(hits) > 0 {
			t.Errorf("eventRaw 自检命中 %v: %q", hits, e.RawScrubbed)
		}
	}

	// UploadNow 对 httptest 接收端
	recv, received := startRecv(t, 202)
	defer recv()
	store2, _ := store.Save(ctx, Update{Enabled: true, Tiers: []string{"profile", "text_samples"}, Endpoint: recv(), Actor: "admin"})
	_ = store2
	rec, err := svc.UploadNow(ctx)
	if err != nil || rec == nil || rec.Status != "sent" || rec.Bytes == 0 {
		t.Fatalf("UploadNow 失败: rec=%+v err=%v", rec, err)
	}
	if !received() {
		t.Fatal("接收端应收到请求")
	}
	// 昨日已有 sent，hasSentYesterday 为真
	sent, err := svc.hasSentYesterday(ctx, day)
	if err != nil || !sent {
		t.Fatalf("昨日应已有成功记录: %v %v", sent, err)
	}
}

func TestCollectSampleCap20(t *testing.T) {
	ctx, client := testdb.New(t)
	sqlDB := openTestSQL(t)
	if err := EnsureSchema(ctx, sqlDB); err != nil {
		t.Fatal(err)
	}
	day := yesterdayUTC()
	if _, err := eventpart.EnsureDays(ctx, sqlDB, eventpart.Parent, day, 0); err != nil {
		t.Fatal(err)
	}
	// 同一规则 25 条告警（昨日），应抽样封顶 20，weight = 25/20 = 1.25
	client.User.Create().SetUsername("alice").SetPasswordHash("x").SetRole("admin").SaveX(ctx)
	asset := client.Asset.Create().SetHostname("h1").SetOs("linux").SaveX(ctx)
	for i := 0; i < 25; i++ {
		ts := day.Add(time.Duration(i) * time.Minute)
		ev := client.Event.Create().SetTs(ts).SetClassUID(1007).SetSource("agent").SetAssetID(asset.ID).
			SetRaw(json.RawMessage(`{"process":{"pid":1,"name":"bash","cmd_line":"bash -c id"}}`)).SaveX(ctx)
		client.Alert.Create().SetTs(ts).SetRuleID("rule-cap").SetSeverity(3).SetAssetID(asset.ID).SetEventID(ev.ID).
			SetCount(1).SetDetail("detail for alice at /home/alice/x").SaveX(ctx)
	}
	// 25 条不同 eventRaw class 1007 也应封顶 20
	store := NewStore(client, testVault(t), testEndpoint, false)
	store.attachDB(sqlDB)
	svc := NewService(store, sqlDB, testSources())
	svc.src.Rules = sigma.LoadDir(t.TempDir())
	salt := []byte("0123456789abcdef0123456789abcdef")
	st := Settings{Enabled: true, Tiers: []string{"structured_samples", "text_samples"}, InstallID: uuid.NewString(), SaltVersion: 1, ConsentVersion: 1, GrantedAt: time.Now().UTC().Format(time.RFC3339)}
	p, err := svc.build(ctx, st, []string{"structured_samples", "text_samples"}, salt, st.InstallID)
	if err != nil {
		t.Fatal(err)
	}
	af := p.Tiers.StructuredSamples.AlertFeatures
	if len(af) != payload.SampleCap {
		t.Fatalf("同规则应封顶 %d 条，得到 %d", payload.SampleCap, len(af))
	}
	if af[0].Weight != 1.25 {
		t.Fatalf("weight 应为 25/20=1.25，得到 %v", af[0].Weight)
	}
	if p.Stats.SamplesDropped.Capped < 5 {
		t.Fatalf("封顶丢弃应计数: %+v", p.Stats.SamplesDropped)
	}
	er := p.Tiers.TextSamples.EventRaw
	if len(er) != payload.SampleCap {
		t.Fatalf("eventRaw 1007 应封顶 %d 条，得到 %d", payload.SampleCap, len(er))
	}
	// 文本样本：detail 经清洗，自检无残留
	at := p.Tiers.TextSamples.AlertText
	if len(at) != payload.SampleCap {
		t.Fatalf("alertText 同规则应封顶 %d 条，得到 %d", payload.SampleCap, len(at))
	}
	for _, a := range at {
		// 非内置/非已知前缀的规则 ID 归一化为 custom:<hmac>
		if !strings.HasPrefix(a.RuleID, "custom:") || a.Day != day.Format("2006-01-02") {
			t.Fatalf("alertText 字段不对: %+v", a)
		}
		// 内容清洗：裸用户名与绝对路径分别成为 user/path 令牌，明文不出现
		if !strings.Contains(a.DetailScrubbed, "<user#") || !strings.Contains(a.DetailScrubbed, "<path#") {
			t.Fatalf("alertText 应含 user/path 令牌: %q", a.DetailScrubbed)
		}
		if strings.Contains(a.DetailScrubbed, "alice") || strings.Contains(a.DetailScrubbed, "/home/") {
			t.Fatalf("alertText 泄漏明文: %q", a.DetailScrubbed)
		}
		if hits := payload.SelfScan(a.DetailScrubbed); len(hits) > 0 {
			t.Fatalf("alertText 自检命中 %v: %q", hits, a.DetailScrubbed)
		}
	}
}

func startRecv(t *testing.T, status int) (func() string, func() bool) {
	t.Helper()
	var url string
	var got bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = true
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"accepted":true}`))
	}))
	t.Cleanup(srv.Close)
	url = srv.URL
	return func() string { return url }, func() bool { return got }
}
