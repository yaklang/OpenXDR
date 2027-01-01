//go:build integration

package containment

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	entcontainment "openxdr/server/ent/containment"
	"openxdr/server/internal/commandgate"
	"openxdr/server/internal/connector"
	"openxdr/server/pb"
)

const leaseHealth = `{"capabilities":{"netblock":{"path":"nft-lease","state":"active"}}}`

// aiGateway WAF 与网关是同一台主机，都开了 AI 审批；probe 是全流量探针的集成
type aiGateway struct {
	*aiWAF
	g     *ent.Gateway
	probe uuid.UUID
}

func gatewaySetup(t *testing.T) *aiGateway {
	a := &aiGateway{aiWAF: aiSetup(t), probe: uuid.New()}
	a.host = a.client.Asset.UpdateOne(a.host).SetCollectorHealth(json.RawMessage(leaseHealth)).SaveX(a.ctx)
	a.g = a.client.Gateway.Create().SetGroupID(a.group).SetAssetID(a.host.ID).SetLabel("公司网关").
		SetAlertIntegrationIds([]uuid.UUID{a.probe}).SetEnabled(true).SetAiApprove(true).SaveX(a.ctx)
	return a
}

// flow 探针报一条告警；edit 改原文，默认是外面主动连进来的 TCP
func (a *aiGateway) flow(src, site string, edit func(raw map[string]any)) *ent.Alert {
	a.t.Helper()
	evidence := map[string]any{"connection_info": map[string]any{"protocol_name": "tcp", "direction_id": 1}}
	if site != "" {
		evidence["http_request"] = map[string]any{"url": map[string]any{"hostname": site}}
	}
	raw := map[string]any{"src_endpoint": map[string]any{"ip": src}, "message": "Web Application Attack | http",
		"metadata":     map[string]any{"asset_role": "destination"},
		"finding_info": map[string]any{"title": "IIS path traversal"}, "evidences": []any{evidence}}
	if edit != nil {
		edit(raw)
	}
	body, _ := json.Marshal(raw)
	al := a.alertOn(a.t, a.host, "ext:ndr:iis", 2004, "", string(body))
	al = a.client.Alert.UpdateOne(al).SetGroupID(a.group).SetIntegrationID(a.probe).SaveX(a.ctx)
	a.client.Event.UpdateOneID(*al.EventID).SetSource(connector.Source).ExecX(a.ctx)
	return al
}

func (a *aiGateway) onGateway() []*ent.Containment {
	return a.client.Containment.Query().Where(entcontainment.KindEQ(kindBlockNetwork)).Order(ent.Asc(entcontainment.FieldCreatedAt), ent.Asc(entcontainment.FieldID)).AllX(a.ctx)
}

func (a *aiGateway) succeed(id string) {
	a.t.Helper()
	if err := a.hub.Complete(a.ctx, *a.host.AgentID, &pb.CommandResult{CommandId: id, Status: pb.CommandResult_SUCCEEDED}); err != nil {
		a.t.Fatal(err)
	}
}

// 只有探针看到的来源：AI 批准后在网关上封，带到期时间；到期下发解除，不续期也不请 AI 复核
func TestAIGatewayBlock(t *testing.T) {
	a := gatewaySetup(t)
	a.incidentWith(t, "suspicious", 60, a.flow(attacker, "console.example", nil))
	a.review()
	rows := a.onGateway()
	if len(rows) != 1 || rows[0].State != entcontainment.StatePending || rows[0].Target != attacker || rows[0].Role != entcontainment.RoleEdge ||
		rows[0].BlockHours != DefaultBlockHours || rows[0].DecidedBy == nil || *rows[0].DecidedBy != commandgate.ReviewerActor || len(a.blocks()) != 0 {
		t.Fatalf("应由 AI 批准在网关上封：%+v", rows)
	}
	f := a.asked[0]
	if f.Point != "gateway" || f.Label != "公司网关" || len(f.TrafficAlerts) != 1 || f.TrafficAlerts[0].Sites[0] != "console.example" || len(f.WAFAlerts) != 0 {
		t.Fatalf("材料不对：%+v", f)
	}
	sent := a.received("web")
	if len(sent) != 1 || sent[0].Kind != pb.CommandKind_BLOCK_NETWORK || sent[0].Target != attacker || sent[0].LeaseExpiresUnix != rows[0].ExpiresAt.Unix() {
		t.Fatalf("指令应带到期时间：%+v", sent)
	}
	a.succeed(sent[0].Id)
	a.tick()
	if got := a.onGateway()[0]; got.State != entcontainment.StateActive {
		t.Fatalf("回执成功应生效：%+v", got)
	}
	if st, err := StatusOf(a.ctx, a.client, nil); err != nil || st.ExecutedLastHour != 0 {
		t.Fatalf("不占自主响应的熔断：%+v %v", st, err)
	}
	// 生效期间又有新告警：不重复提，也不延长
	until := *a.onGateway()[0].ExpiresAt
	a.flow(attacker, "console.example", nil)
	a.review()
	if got := a.onGateway(); len(got) != 1 || !got[0].ExpiresAt.Equal(until) {
		t.Fatalf("不该重复提或延长：%+v", got)
	}
	a.client.Containment.UpdateOne(rows[0]).SetExpiresAt(a.e.now().Add(-time.Second)).ExecX(a.ctx)
	a.tick()
	sent = a.received("web")
	if len(sent) != 1 || sent[0].Kind != pb.CommandKind_UNBLOCK_NETWORK || sent[0].LeaseExpiresUnix == 0 {
		t.Fatalf("到期应下发解除，只解带期限的：%+v", sent)
	}
	a.succeed(sent[0].Id)
	a.tick()
	if got := a.onGateway()[0]; got.State != entcontainment.StateExpired || got.Reviews != 0 {
		t.Fatalf("应按到期结束：%+v", got)
	}
}

// 探针报的这些都不能拿来封
func TestAIGatewayEvidence(t *testing.T) {
	connection := func(key string, value any) func(map[string]any) {
		return func(raw map[string]any) {
			raw["evidences"].([]any)[0].(map[string]any)["connection_info"].(map[string]any)[key] = value
		}
	}
	for name, edit := range map[string]func(map[string]any){
		"UDP 来源可以伪造":   connection("protocol_name", "udp"),
		"方向没说明":        connection("direction_id", 0),
		"往外的连接，来源是服务器": connection("direction_id", 2),
		"来源那边才是我们的主机":  func(raw map[string]any) { raw["metadata"] = map[string]any{"asset_role": "source"} },
		"真实来源只在转发头里": func(raw map[string]any) {
			raw["src_endpoint"] = map[string]any{"ip": "10.66.1.183"}
			raw["evidences"].([]any)[0].(map[string]any)["http_request"] = map[string]any{"x_forwarded_for": []string{attacker}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			a := gatewaySetup(t)
			a.incidentWith(t, "malicious", 99, a.flow(attacker, "", edit))
			a.review()
			if rows := a.onGateway(); len(rows) != 0 || len(a.asked) != 0 {
				t.Fatalf("不该提出：%+v", rows)
			}
		})
	}
}

// 受保护的地址、停用、离线、agent 太旧、有人已手动封着，都不封
func TestAIGatewayRefused(t *testing.T) {
	for name, setup := range map[string]func(a *aiGateway){
		"没开 AI 审批": func(a *aiGateway) { a.g.Update().SetAiApprove(false).ExecX(a.ctx) },
		"停用":       func(a *aiGateway) { a.g.Update().SetEnabled(false).ExecX(a.ctx) },
		"agent 离线": func(a *aiGateway) { a.hub.Detach(*a.host.AgentID, a.inbox["web"]) },
		"agent 不能本地到期": func(a *aiGateway) {
			a.client.Asset.UpdateOne(a.host).SetCollectorHealth(json.RawMessage(`{"capabilities":{"netblock":{"path":"","state":"unavailable"}}}`)).ExecX(a.ctx)
		},
		"登记的管理通道": func(a *aiGateway) {
			a.client.Fact.Create().SetKind("channel").SetSubject(attacker).SetContent("VPN 出口").SetCreatedBy("ada").ExecX(a.ctx)
		},
		"平台用户最近从这里登录": func(a *aiGateway) {
			a.client.AuditLog.Create().SetUsername("ada").SetAction("login").SetTarget("").SetRemoteAddr(attacker).ExecX(a.ctx)
		},
		"有人从这里正常登录过": func(a *aiGateway) {
			if _, err := a.db.Exec(`INSERT INTO auth_events(event_id,asset_id,ts,src_ip,service,source_kind,account,success) VALUES($1,$2,$3,$4,'sshd','agent','ada',true)`,
				uuid.New(), a.host.ID, time.Now().Add(-time.Hour), attacker); err != nil {
				a.t.Fatal(err)
			}
		},
		"别组主机的公网地址": func(a *aiGateway) {
			other := a.client.Group.Create().SetName("other").SaveX(a.ctx).ID
			a.client.Asset.Create().SetHostname("vps").SetGroupID(other).SetIPAddrs([]string{attacker}).ExecX(a.ctx)
		},
		"有人已手动封着": func(a *aiGateway) {
			a.client.Command.Create().SetKind("block_network").SetTarget(attacker).SetAssetID(a.host.ID).SetStatus("succeeded").SetIssuedBy("boss").ExecX(a.ctx)
		},
	} {
		t.Run(name, func(t *testing.T) {
			a := gatewaySetup(t)
			setup(a)
			a.incidentWith(t, "malicious", 99, a.flow(attacker, "console.example", nil))
			a.review()
			for _, c := range a.onGateway() {
				if c.CommandID != nil {
					t.Fatalf("不该下发：%+v", c)
				}
			}
			if name != "agent 离线" && len(a.received("web")) != 0 {
				t.Fatal("不该有指令")
			}
		})
	}
}

// 封在哪里：WAF 报过的归 WAF；探针看到它还打 WAF 之外的网站，再加网关。两边的材料合在一起
func TestAIGatewayWhere(t *testing.T) {
	a := gatewaySetup(t)
	a.incidentWith(t, "suspicious", 60, a.report(attacker), a.flow(attacker, "shop.example", nil))
	a.review()
	if len(a.blocks()) != 1 || len(a.onGateway()) != 0 {
		t.Fatalf("只打 WAF 保护的网站，应只在 WAF 封：%+v %+v", a.blocks(), a.onGateway())
	}
	if f := a.asked[0]; f.Point != "waf" || len(f.WAFAlerts) != 1 || len(f.TrafficAlerts) != 1 {
		t.Fatalf("两边的证据应合在一起：%+v", f)
	}
	a.incidentWith(t, "suspicious", 60, a.flow(attacker, "console.example", nil))
	a.review()
	if rows := a.onGateway(); len(rows) != 1 || rows[0].Target != attacker {
		t.Fatalf("还在打别的网站，应在网关再封：%+v", rows)
	}
}

// 封着的时候有人又手动封了同一个地址：到期与提前解除都只解带期限的那条，人封的由 agent 保留，也不再叠新的
func TestAIGatewayKeepsManualBlock(t *testing.T) {
	for name, end := range map[string]func(a *aiGateway){
		"到期": func(a *aiGateway) {
			a.client.Containment.UpdateOne(a.onGateway()[0]).SetExpiresAt(a.e.now().Add(-time.Second)).ExecX(a.ctx)
			a.tick()
		},
		"提前解除": func(a *aiGateway) {
			if _, err := Lift(a.ctx, a.client, a.hub, a.onGateway()[0], "ada", ""); err != nil {
				a.t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			a := gatewaySetup(t)
			a.incidentWith(t, "suspicious", 60, a.flow(attacker, "", nil))
			a.review()
			a.succeed(a.received("web")[0].Id)
			a.tick()
			a.client.Command.Create().SetCreatedAt(time.Now()).SetKind("block_network").SetTarget(attacker).SetAssetID(a.host.ID).
				SetStatus("succeeded").SetIssuedBy("boss").ExecX(a.ctx)
			end(a)
			sent := a.received("web")
			if len(sent) != 1 || sent[0].Kind != pb.CommandKind_UNBLOCK_NETWORK || sent[0].LeaseExpiresUnix == 0 {
				t.Fatalf("应只解带期限的：%+v", sent)
			}
			a.succeed(sent[0].Id)
			a.tick()
			if held, err := heldByOthers(a.ctx, a.client, a.host.ID, attacker); err != nil || !held {
				t.Fatalf("人封的还在：%v %v", held, err)
			}
		})
	}
}

// 到期时 agent 离线：它自己会解，平台等它回来再确认，不改到期时间
func TestAIGatewayExpiresOffline(t *testing.T) {
	a := gatewaySetup(t)
	a.incidentWith(t, "suspicious", 60, a.flow(attacker, "", nil))
	a.review()
	a.succeed(a.received("web")[0].Id)
	a.tick()
	a.hub.Detach(*a.host.AgentID, a.inbox["web"])
	until := a.e.now().Add(-time.Second).Truncate(time.Second)
	a.client.Containment.UpdateOne(a.onGateway()[0]).SetExpiresAt(until).ExecX(a.ctx)
	a.tick()
	if got := a.onGateway()[0]; got.State != entcontainment.StateActive || !got.ExpiresAt.Equal(until) || got.LiftCommandID != nil {
		t.Fatalf("应原样等着：%+v", got)
	}
	a.inbox["web"] = a.hub.Attach(*a.host.AgentID)
	a.tick()
	if sent := a.received("web"); len(sent) != 1 || sent[0].Kind != pb.CommandKind_UNBLOCK_NETWORK {
		t.Fatalf("回来后应确认解除：%+v", sent)
	}
}

// 批准后还没建指令就断了：占着限额，过了宽限期记失败，不补发
func TestAIGatewayUnsent(t *testing.T) {
	a := gatewaySetup(t)
	pending := func(started time.Duration) *ent.Containment {
		id := uuid.New()
		return a.client.Containment.Create().SetGroupID(a.group).SetAssetID(a.host.ID).SetKind(kindBlockNetwork).SetTarget("203.0.113.9").SetKey(id.String()).
			SetAlertID(uuid.New()).SetSignal(SignalAIReview).SetReason("扫描").SetRole("edge").SetState("pending").SetBlockHours(4).SetCommandID(id).
			SetExpiresAt(a.e.now().Add(4*time.Hour - started)).SaveX(a.ctx)
	}
	fresh := pending(time.Minute)
	for range maxGatewayBlocksPerHour - 1 {
		pending(time.Minute)
	}
	if held, err := a.e.gatewayQuota(a.ctx, a.host.ID); err != nil || held == "" {
		t.Fatalf("还没建指令的也要占限额：%q %v", held, err)
	}
	stale := pending(6 * time.Minute)
	a.tick()
	if got := a.client.Containment.GetX(a.ctx, stale.ID); got.State != entcontainment.StateFailed {
		t.Fatalf("应记失败：%+v", got)
	}
	if got := a.client.Containment.GetX(a.ctx, fresh.ID); got.State != entcontainment.StatePending || len(a.received("web")) != 0 {
		t.Fatalf("宽限期内不动：%+v", got)
	}
}

// 问模型期间有人登录成功：不封。普通封锁到期过不算惯犯，仍从 4 小时起
func TestAIGatewayWhileAsking(t *testing.T) {
	a := gatewaySetup(t)
	a.client.Containment.Create().SetGroupID(a.group).SetAssetID(a.host.ID).SetKind(kindBlockNetwork).SetTarget(attacker).
		SetKey(action{asset: a.host, kind: kindBlockNetwork, target: attacker}.key()).SetAlertID(uuid.New()).SetSignal("spray").SetReason("喷洒").
		SetRole("edge").SetState("expired").SetCreatedAt(a.e.now().Add(-48 * time.Hour)).SetEndedAt(a.e.now().Add(-47 * time.Hour)).ExecX(a.ctx)
	judge := a.e.BlockJudge
	a.e.BlockJudge = func(ctx context.Context, material string) (bool, string, error) {
		if _, err := a.db.Exec(`INSERT INTO auth_events(event_id,asset_id,ts,src_ip,service,source_kind,account,success) VALUES($1,$2,$3,$4,'sshd','agent','ada',true)`,
			uuid.New(), a.host.ID, time.Now(), attacker); err != nil {
			t.Fatal(err)
		}
		return judge(ctx, material)
	}
	a.incidentWith(t, "malicious", 99, a.flow(attacker, "", nil))
	a.review()
	rows := a.onGateway()
	if got := rows[len(rows)-1]; len(a.asked) != 1 || got.CommandID != nil || got.State != entcontainment.StateSkipped || got.BlockHours != DefaultBlockHours {
		t.Fatalf("应放弃，时长应是首次的：%+v", got)
	}
}

// 扫描期间封锁点被删：不留下没人能批的提案
func TestAIGatewayGone(t *testing.T) {
	a := gatewaySetup(t)
	al := a.flow(attacker, "", nil)
	a.incidentWith(t, "malicious", 99, al)
	a.client.Gateway.DeleteOne(a.g).ExecX(a.ctx)
	_, err := a.e.proposeBlock(a.ctx, gatewayPoint(a.g), al, attacker, DefaultBlockHours, SignalAIReview, "扫描")
	if !errors.Is(err, ErrBlockRejected) || len(a.onGateway()) != 0 {
		t.Fatalf("应拒绝：%v", err)
	}
}

// 网关影响所有网站，限额更低
func TestAIGatewayQuota(t *testing.T) {
	a := gatewaySetup(t)
	var alerts []*ent.Alert
	for i := range maxGatewayBlocksPerHour + 2 {
		alerts = append(alerts, a.flow(fmt.Sprintf("203.0.113.%d", 20+i), "", nil))
	}
	a.incidentWith(t, "malicious", 99, alerts...)
	a.review()
	a.review()
	sent := 0
	for _, c := range a.onGateway() {
		if c.CommandID != nil {
			sent++
		}
	}
	if sent != maxGatewayBlocksPerHour || len(a.asked) != maxGatewayBlocksPerHour {
		t.Fatalf("下发 %d 条、问了 %d 次", sent, len(a.asked))
	}
}

// 关掉开关：没审完的退回给人；人批准的照样定时、照样下发
func TestAIGatewayHandoff(t *testing.T) {
	a := gatewaySetup(t)
	a.fail = errors.New("模型不通")
	a.incidentWith(t, "malicious", 99, a.flow(attacker, "", nil))
	_ = a.e.ReviewBlocks(a.ctx)
	a.g.Update().SetAiApprove(false).ExecX(a.ctx)
	a.review()
	c := a.onGateway()[0]
	if c.Signal != SignalVerdict || c.State != entcontainment.StateProposed {
		t.Fatalf("应退回给人：%+v", c)
	}
	if out := a.waf.approve(c); out.State != entcontainment.StatePending || out.ExpiresAt == nil || len(a.received("web")) != 1 {
		t.Fatalf("人批准应下发：%+v", out)
	}
}

// 配置：须是本组装了 agent 的主机与授权了的集成；有封锁没结束不能删
func TestGatewayConfig(t *testing.T) {
	a := gatewaySetup(t)
	save := func(id *uuid.UUID, in GatewayInput) (g *ent.Gateway, err error) {
		tx, err := a.client.Tx(a.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if g, err = SaveGateway(a.ctx, tx, id, in); err == nil {
			err = tx.Commit()
		}
		return g, err
	}
	in := GatewayInput{AssetID: a.host.ID, Label: "网关", AlertIntegrationIDs: []uuid.UUID{a.probe}}
	if _, err := save(&a.g.ID, in); err != nil {
		t.Fatalf("没换的来源不再查：%v", err)
	}
	for _, source := range []uuid.UUID{uuid.New(), a.source} {
		in.AlertIntegrationIDs = []uuid.UUID{source}
		if _, err := save(&a.g.ID, in); !errors.Is(err, ErrGatewaySource) {
			t.Fatalf("没授权的集成、WAF 的告警来源都不行：%v", err)
		}
	}
	bare := a.client.Asset.Create().SetHostname("bare").SetGroupID(a.group).SaveX(a.ctx)
	if _, err := save(nil, GatewayInput{AssetID: bare.ID, Label: "x"}); !errors.Is(err, ErrGatewayAsset) {
		t.Fatalf("没装 agent 的不行：%v", err)
	}
	a.g.Update().SetEnabled(true).SetAiApprove(true).SetAlertIntegrationIds([]uuid.UUID{a.probe}).ExecX(a.ctx)
	a.incidentWith(t, "malicious", 99, a.flow(attacker, "", nil))
	a.review()
	tx, _ := a.client.Tx(a.ctx)
	defer tx.Rollback()
	if err := DeleteGateway(a.ctx, tx, a.g.ID); !errors.Is(err, ErrGatewayBusy) {
		t.Fatalf("还有封锁不能删：%v", err)
	}
}

// proxied 网关解开 HTTPS 后转发的请求：连接来源是网关，访客由 ingest 核对后记在 visitor_ip
func (a *aiGateway) proxied(visitor, site string) *ent.Alert {
	return a.flow("10.66.1.183", site, func(raw map[string]any) {
		raw["metadata"] = map[string]any{"asset_role": "source", "visitor_ip": visitor}
		evidence := raw["evidences"].([]any)[0].(map[string]any)
		evidence["connection_info"].(map[string]any)["direction_id"] = 3
		request, _ := evidence["http_request"].(map[string]any)
		if request == nil {
			request = map[string]any{}
		}
		request["x_forwarded_for"] = []string{visitor}
		evidence["http_request"] = request
	})
}

// 网关转发的攻击：打开信任、流量里也查到访客那时连着网关，才在网关上封访客
func TestAIGatewayProxied(t *testing.T) {
	a := gatewaySetup(t)
	a.incidentWith(t, "suspicious", 60, a.proxied(attacker, "console.example"))
	own := Contact{Host: a.host.IPAddrs[0], Port: 443, TCP: true, Counted: true, Sent: true, Answered: true}
	var found Contacts
	reason, calls := "", 0
	a.e.Contacts = func(_ context.Context, group uuid.UUID, address, _ string, from, to time.Time) (Contacts, string, error) {
		calls++
		if group != a.group || address != attacker || !from.Before(to) {
			t.Errorf("回查条件不对：%s %s %s–%s", group, address, from, to)
		}
		return found, reason, nil
	}
	a.review()
	if len(a.onGateway()) != 0 {
		t.Fatal("没打开信任不该提出")
	}
	a.g = a.g.Update().SetTrustForwarded(true).SaveX(a.ctx)
	a.review()
	if rows := a.onGateway(); len(rows) != 1 || rows[0].State != entcontainment.StateProposed || rows[0].Target != attacker || len(a.asked) != 0 || calls != 1 || !strings.Contains(rows[0].Reason, "人工批准前") {
		t.Fatalf("还没查到连接，应先等着、不问模型：%+v 查了 %d 次", rows, calls)
	}
	a.review()
	if calls != 1 {
		t.Fatal("没到时间不该再查")
	}
	now := time.Now().Add(visitRetry + time.Second)
	a.e.Now = func() time.Time { return now }
	found.Items = []Contact{own}
	a.review()
	rows := a.onGateway()
	if len(rows) != 1 || rows[0].CommandID == nil || len(a.asked) != 1 {
		t.Fatalf("查到了应送审并封锁：%+v", rows)
	}
	if f := a.asked[0]; len(f.TrafficAlerts) != 1 || f.TrafficAlerts[0].ViaGateway != 1 || f.TrafficAlerts[0].Forwarded != 0 || f.TrafficAlerts[0].Sites[0] != "console.example" {
		t.Fatalf("材料不对：%+v", f.TrafficAlerts)
	}
}

// 送审时带上这个地址的请求总量：转发的只认打开了信任的网关；数不到照常审
func TestAIBlockRequestTotals(t *testing.T) {
	a := gatewaySetup(t)
	al := a.proxied(attacker, "console.example")
	a.incidentWith(t, "suspicious", 60, al, a.flow(attacker, "shop.example", nil))
	total := &RequestCount{Requests: 554, Paths: 272, Sites: 2, Status4xx: 553, First: al.Ts, Last: al.Ts}
	reason, calls, trusted := "timeout", 0, false
	a.e.Requests = func(_ context.Context, group uuid.UUID, address string, gateways []string, from, to time.Time) (Requests, string, error) {
		calls++
		if group != a.group || address != attacker || to.Sub(from) != requestWindow || to.After(a.e.now()) || to.Before(al.Ts) || from.After(al.Ts) {
			t.Errorf("条件不对：%s %s %s–%s", group, address, from, to)
		}
		if want := reachable(a.host); trusted && !slices.Equal(gateways, want) || !trusted && gateways != nil {
			t.Errorf("认的网关地址不对：%v", gateways)
		}
		return Requests{ViaGateway: total}, reason, nil
	}
	a.approve = false
	a.review()
	if calls != 1 || len(a.asked) != 1 || a.asked[0].Requests != nil {
		t.Fatalf("数不到也应照常送审，不带总量：查了 %d 次，%+v", calls, a.asked)
	}
	a.client.Containment.Delete().ExecX(a.ctx)
	a.g = a.g.Update().SetTrustForwarded(true).SaveX(a.ctx)
	reason, trusted = "", true
	a.review()
	a.client.Containment.Delete().ExecX(a.ctx)
	total = nil
	a.review()
	if calls != 3 || len(a.asked) != 3 || a.asked[1].Requests == nil || a.asked[1].Requests.Direct != nil || a.asked[1].Requests.ViaGateway.Status4xx != 553 || a.asked[2].Requests != nil {
		t.Fatalf("材料里应有总量：查了 %d 次，%+v", calls, a.asked)
	}
}

// 流量里没有访客自己与网关的连接：转发头可能是伪造的，不封
func TestAIGatewayProxiedForged(t *testing.T) {
	udp := Contact{Host: "10.66.1.183", Counted: true, Sent: true, Answered: true}
	silent, other := udp, udp
	silent.TCP, silent.Answered = true, false
	other.TCP, other.Host = true, "10.66.1.99"
	for name, c := range map[string]struct {
		reason string
		after  time.Duration
		items  []Contact
		want   entcontainment.State
	}{
		"等够了还没有":   {"", visitPatience, []Contact{udp, silent, other}, entcontainment.StateDeclined},
		"没有流量回查":   {"no_source", 0, nil, entcontainment.StateDeclined},
		"一时查不到，再等": {"timeout", visitPatience, nil, entcontainment.StateProposed},
	} {
		t.Run(name, func(t *testing.T) {
			a := gatewaySetup(t)
			a.g = a.g.Update().SetTrustForwarded(true).SaveX(a.ctx)
			a.incidentWith(t, "malicious", 99, a.proxied(attacker, ""))
			now := time.Now().Add(c.after + time.Second)
			a.e.Now = func() time.Time { return now }
			a.e.Contacts = func(context.Context, uuid.UUID, string, string, time.Time, time.Time) (Contacts, string, error) {
				return Contacts{Items: c.items}, c.reason, nil
			}
			a.review()
			if rows := a.onGateway(); len(rows) != 1 || rows[0].State != c.want || rows[0].CommandID != nil || len(a.asked) != 0 {
				t.Fatalf("%+v", rows)
			}
		})
	}
}

// 换地址的访客经网关打 WAF 护着的网站，探针也会看到同一批请求：仍算临时出口，不逐个封；还打了别的网站、或自己直接连进来过的照常送审
func TestAIBlockRotatingSeenByProbe(t *testing.T) {
	a := gatewaySetup(t)
	a.g = a.g.Update().SetTrustForwarded(true).SetAiApprove(false).SaveX(a.ctx)
	const hop, wider, plain = "203.0.113.10", "203.0.113.11", "203.0.113.12"
	all := []*ent.Alert{a.report("203.0.113.90"), a.proxied(hop, "shop.example"), a.proxied(wider, "console.example"), a.flow(plain, "shop.example", nil)}
	for i := range rotatingAddresses {
		all = append(all, a.banned(fmt.Sprintf("203.0.113.%d", 10+i), "ban-1"))
	}
	a.incidentWith(t, "suspicious", 62, all...)
	a.tick()
	a.review()
	a.review()
	asked := map[string]bool{}
	for _, f := range a.asked {
		asked[f.Address] = true
	}
	if asked[hop] || !asked[wider] || !asked[plain] {
		t.Fatalf("送审的不对：%v", asked)
	}
}

// connected 流量里查得到访客连着网关；返回查了几次
func (a *aiGateway) connected() *int {
	calls := 0
	a.e.Contacts = func(context.Context, uuid.UUID, string, string, time.Time, time.Time) (Contacts, string, error) {
		calls++
		return Contacts{Items: []Contact{{Host: a.host.IPAddrs[0], TCP: true, Counted: true, Sent: true, Answered: true}}}, "", nil
	}
	return &calls
}

// 关掉信任或换掉探针后，之前的转发告警不再算数：正在问模型的那次作废，等着回查的直接驳回
func TestAIGatewayProxiedRevoked(t *testing.T) {
	for name, revoke := range map[string]func(*ent.GatewayUpdateOne) *ent.GatewayUpdateOne{
		"关掉信任": func(u *ent.GatewayUpdateOne) *ent.GatewayUpdateOne { return u.SetTrustForwarded(false) },
		"换了探针": func(u *ent.GatewayUpdateOne) *ent.GatewayUpdateOne {
			return u.SetAlertIntegrationIds([]uuid.UUID{uuid.New()})
		},
	} {
		for _, asking := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s，正在问模型=%v", name, asking), func(t *testing.T) {
				a := gatewaySetup(t)
				a.g = a.g.Update().SetTrustForwarded(true).SaveX(a.ctx)
				a.incidentWith(t, "malicious", 99, a.proxied(attacker, ""))
				change := func() { revoke(a.client.Gateway.UpdateOneID(a.g.ID)).ExecX(a.ctx) }
				if asking {
					a.connected()
					a.during = change
				} else {
					a.e.Contacts = func(context.Context, uuid.UUID, string, string, time.Time, time.Time) (Contacts, string, error) {
						return Contacts{}, "", nil
					}
				}
				a.review()
				if rows := a.onGateway(); len(rows) != 1 || rows[0].State != entcontainment.StateProposed || rows[0].CommandID != nil {
					t.Fatalf("不该下发：%+v", rows)
				}
				a.during = nil
				if !asking {
					change()
				}
				a.connected()
				now := time.Now().Add(blockReviewBackoff + time.Second)
				a.e.Now = func() time.Time { return now }
				asked := len(a.asked)
				a.review()
				if rows := a.onGateway(); len(rows) != 1 || rows[0].State != entcontainment.StateDeclined || rows[0].CommandID != nil || len(a.asked) != asked {
					t.Fatalf("应驳回且不再问模型：%+v", rows)
				}
			})
		}
	}
}

// 两台网关用同一个探针，或者封锁点换了主机：只有转发它的那台能据此封
func TestAIGatewayProxiedElsewhere(t *testing.T) {
	a := gatewaySetup(t)
	a.g = a.g.Update().SetTrustForwarded(true).SaveX(a.ctx)
	calls := a.connected()
	other := a.client.Asset.Create().SetHostname("gw2").SetGroupID(a.group).SetAgentID(uuid.New()).SetIPAddrs([]string{"10.66.1.184"}).SaveX(a.ctx)
	second := a.client.Gateway.Create().SetGroupID(a.group).SetAssetID(other.ID).SetLabel("另一个入口").SetAlertIntegrationIds([]uuid.UUID{a.probe}).
		SetEnabled(true).SetAiApprove(true).SetTrustForwarded(true).SaveX(a.ctx)
	a.incidentWith(t, "malicious", 99, a.proxied(attacker, "console.example"))
	a.review()
	if rows := a.onGateway(); len(rows) != 1 || rows[0].AssetID != a.host.ID || rows[0].CommandID == nil || *calls != 1 {
		t.Fatalf("只该在转发它的网关上封：%+v", rows)
	}
	// 证据材料同样只算自己转发的；WAF 审批时哪台转发的都算
	for want, p := range map[int]blockPoint{0: gatewayPoint(second), 1: wafPoint(a.x)} {
		f, err := a.e.blockFacts(a.ctx, p, a.onGateway()[0], a.client.Incident.Query().OnlyX(a.ctx))
		if err != nil || len(f.TrafficAlerts) != want {
			t.Errorf("%s 的材料应有 %d 条探针告警：%+v %v", p.label, want, f.TrafficAlerts, err)
		}
	}
	// 第一台换掉探针，第二台还用着：第一台以前转发的，WAF 审批时也不再算
	a.client.Gateway.UpdateOneID(a.g.ID).SetAlertIntegrationIds([]uuid.UUID{uuid.New()}).ExecX(a.ctx)
	if f, err := a.e.blockFacts(a.ctx, wafPoint(a.x), a.onGateway()[0], a.client.Incident.Query().OnlyX(a.ctx)); err != nil || len(f.TrafficAlerts) != 0 {
		t.Errorf("换掉的探针报的不该进材料：%+v %v", f.TrafficAlerts, err)
	}
	a.client.Gateway.UpdateOneID(a.g.ID).SetAlertIntegrationIds([]uuid.UUID{a.probe}).ExecX(a.ctx)
	// 还没提出就换了主机
	a.client.Containment.Delete().ExecX(a.ctx)
	a.client.Gateway.DeleteOne(second).ExecX(a.ctx)
	a.client.Gateway.UpdateOneID(a.g.ID).SetAssetID(other.ID).ExecX(a.ctx)
	a.review()
	if rows := a.onGateway(); len(rows) != 0 {
		t.Fatalf("旧主机转发的不该算到新主机头上：%+v", rows)
	}
}

// 严重的转发告警规则太多，把它直接连进来的那条挤出了材料：仍算直接连过，不用回查
func TestAIGatewayDirectBeyondMaterial(t *testing.T) {
	a := gatewaySetup(t)
	a.g = a.g.Update().SetTrustForwarded(true).SaveX(a.ctx)
	all := []*ent.Alert{a.flow(attacker, "", nil).Update().SetSeverity(3).SaveX(a.ctx)}
	for i := range maxFactRules {
		all = append(all, a.proxied(attacker, "").Update().SetRuleID(fmt.Sprintf("ext:ndr:r%d", i)).SetSeverity(5).SaveX(a.ctx))
	}
	a.incidentWith(t, "malicious", 99, all...)
	a.review()
	if rows := a.onGateway(); len(rows) != 1 || rows[0].CommandID == nil || len(a.asked) != 1 || !a.asked[0].Partial {
		t.Fatalf("没有流量回查也该照常审批：%+v", rows)
	}
}

// 访客的会话太多、没列全：再只查它和网关之间的，还列不全就往前翻，翻够了仍没有才驳回
func TestAIGatewayProxiedPartial(t *testing.T) {
	for name, c := range map[string]struct {
		found   int // 第几回查到，0 表示一直没有
		lookups int
		want    entcontainment.State
	}{
		"网关那边查到": {2, 2, entcontainment.StatePending},
		"往前翻到":   {4, 4, entcontainment.StatePending},
		"翻够了没有":  {0, maxVisitLookups, entcontainment.StateDeclined},
	} {
		t.Run(name, func(t *testing.T) {
			a := gatewaySetup(t)
			a.g = a.g.Update().SetTrustForwarded(true).SaveX(a.ctx)
			a.incidentWith(t, "malicious", 99, a.proxied(attacker, ""))
			now := time.Now().Add(visitPatience + time.Second)
			a.e.Now = func() time.Time { return now }
			n := 0
			var before time.Time
			a.e.Contacts = func(_ context.Context, _ uuid.UUID, _, peer string, _, to time.Time) (Contacts, string, error) {
				if n++; n == 1 {
					return Contacts{Partial: true, Items: []Contact{{Host: "10.66.1.99", TCP: true, Answered: true, Start: to}}}, "", nil
				}
				if peer != a.host.IPAddrs[0] || n > 2 && !to.Equal(before) {
					t.Errorf("第 %d 回查的不对：%s %s", n, peer, to)
				}
				before = to.Add(-time.Minute)
				return Contacts{Partial: true, Items: []Contact{{Host: peer, TCP: true, Answered: n == c.found, Start: before.Add(-time.Hour), End: before}}}, "", nil
			}
			a.review()
			if rows := a.onGateway(); len(rows) != 1 || rows[0].State != c.want || n != c.lookups {
				t.Fatalf("查了 %d 回：%+v", n, rows)
			}
		})
	}
}

// 流量源不通：一轮只等一次超时，不耽误别的；恢复之后接着审
func TestAIGatewayLookupDown(t *testing.T) {
	a := gatewaySetup(t)
	a.g = a.g.Update().SetTrustForwarded(true).SaveX(a.ctx)
	a.incidentWith(t, "malicious", 99, a.proxied(attacker, ""), a.proxied("203.0.113.61", ""), a.flow("203.0.113.62", "", nil))
	calls := 0
	a.e.Contacts = func(context.Context, uuid.UUID, string, string, time.Time, time.Time) (Contacts, string, error) {
		calls++
		return Contacts{}, "timeout", nil
	}
	a.review()
	if calls != 1 || len(a.asked) != 1 || a.asked[0].Address != "203.0.113.62" {
		t.Fatalf("查了 %d 次，送审 %+v", calls, a.asked)
	}
	a.review()
	a.review()
	if calls != 2 {
		t.Fatalf("各查一次后应隔一阵再查：%d", calls)
	}
	a.connected()
	now := time.Now().Add(blockReviewBackoff + time.Second)
	a.e.Now = func() time.Time { return now }
	a.review()
	if len(a.asked) != 3 {
		t.Fatalf("恢复后应接着审：%+v", a.asked)
	}
}

// 前面的一直查不出结果，后面的也轮得到
func TestAIGatewayLookupFair(t *testing.T) {
	a := gatewaySetup(t)
	a.g = a.g.Update().SetTrustForwarded(true).SaveX(a.ctx)
	const last = 24
	var all []*ent.Alert
	for i := range last + 1 {
		at := time.Now().Add(time.Duration(i-60) * time.Second)
		all = append(all, a.proxied(fmt.Sprintf("203.0.113.%d", 100+i), "").Update().SetLastTs(at).SaveX(a.ctx))
	}
	a.incidentWith(t, "malicious", 99, all...)
	a.e.Contacts = func(_ context.Context, _ uuid.UUID, address, _ string, _, _ time.Time) (Contacts, string, error) {
		if address == fmt.Sprintf("203.0.113.%d", 100+last) {
			return Contacts{Items: []Contact{{Host: a.host.IPAddrs[0], TCP: true, Answered: true}}}, "", nil
		}
		return Contacts{}, "timeout", nil
	}
	fails := 1
	a.e.BlockJudge = func(context.Context, string) (bool, string, error) { // 第一次模型也没答上来，之后还得轮得到
		if fails--; fails >= 0 {
			return false, "", errors.New("模型暂时不通")
		}
		return true, "扫描", nil
	}
	start := time.Now()
	for i := range 60 {
		now := start.Add(time.Duration(i) * 16 * time.Second)
		a.e.Now = func() time.Time { return now }
		a.review()
	}
	if n := a.client.Containment.Query().Where(entcontainment.CommandIDNotNil()).CountX(a.ctx); n != 1 || fails >= 0 {
		t.Fatalf("查得到的那条应已批准：%d", n)
	}
}

// 问模型期间关掉信任，模型说不封也不算数：它自己直接连进来的证据要重新看
func TestAIGatewayRejectedOnOldSettings(t *testing.T) {
	a := gatewaySetup(t)
	a.g = a.g.Update().SetTrustForwarded(true).SaveX(a.ctx)
	a.incidentWith(t, "malicious", 99, a.proxied(attacker, ""), a.flow(attacker, "", nil))
	a.approve = false
	a.during = func() { a.client.Gateway.UpdateOneID(a.g.ID).SetTrustForwarded(false).ExecX(a.ctx) }
	a.review()
	if rows := a.onGateway(); len(rows) != 1 || rows[0].State != entcontainment.StateProposed {
		t.Fatalf("旧配置下的驳回不算：%+v", rows)
	}
	a.approve, a.during = true, nil
	now := time.Now().Add(blockReviewBackoff + time.Second)
	a.e.Now = func() time.Time { return now }
	a.review()
	if rows := a.onGateway(); rows[0].CommandID == nil || len(a.asked) != 2 || a.asked[1].TrafficAlerts[0].ViaGateway != 0 {
		t.Fatalf("应按新配置重审：%+v", rows)
	}
}
