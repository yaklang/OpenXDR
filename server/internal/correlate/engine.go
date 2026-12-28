// Package correlate 关联引擎：周期性把未归属的告警聚合成 incident。
// 策略：进程血缘、受害方证据指向的横向源头、同一归属桶（资产 + 容器）时间窗口内的告警、
// 同资产同规则同实体的复发与源主机连接记录里的横向移动归入同一个 open/triaged incident。
package correlate

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/alert"
	"openxdr/server/ent/asset"
	"openxdr/server/ent/event"
	"openxdr/server/ent/incident"
	"openxdr/server/internal/attemptoutcome"
	"openxdr/server/internal/automation"
	"openxdr/server/internal/closurereview"
	"openxdr/server/internal/connector"
	"openxdr/server/internal/incidentstate"
	"openxdr/server/internal/intel"
	"openxdr/server/internal/sigma"
)

// 进程血缘上溯的层数上限，防止父子关系成环时打转
const maxLineageDepth = 16

var (
	errNoLineage = errors.New("无可用的进程血缘")
	errNoLateral = errors.New("无横向移动痕迹")
	errNoWindow  = errors.New("时间窗内无可归属的 incident")
)

type Engine struct {
	DB            *ent.Client
	SQL           *sql.DB
	Rules         sigma.Catalog
	Window        time.Duration
	Interval      time.Duration
	MaxGraphNodes int
	// RecurSpan 同资产同规则同实体的复发并回未结案 incident 的最长跨度（从 incident 创建起算），0 关闭
	RecurSpan time.Duration
	// RecurCoarse 进程类告警再按粗键（映像+用户+父进程映像，命令行不入键）归并复发；解释器类仍按完整命令行
	RecurCoarse bool
	// Intel 本批重开已结案事件（撤销其 IOC 确认）后重载情报库；为空时只改状态
	Intel *intel.Store
	// intelStatus 本批重开事件时撤销 IOC 确认，由 runBatch 设置
	intelStatus func(ctx context.Context, db *ent.Client, incidentID uuid.UUID, status, actor string) (bool, error)
}

func (e *Engine) Run(ctx context.Context) {
	ticker := time.NewTicker(e.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := e.batch(ctx); err != nil {
				slog.Error("关联批次失败", "err", err)
			}
		}
	}
}

var errIncidentClosed = errors.New("incident closed concurrently")

// intake 一轮里各来源的取批名额，按顺序各自成批提交。第三方连接器单独一批、排在后面：
// 它灌多少告警、报多早的时间都不占第一方的名额，处理失败也不拖回第一方已归并的结果
type intake struct {
	external bool
	limit    int
}

var intakes = []intake{{false, 500}, {true, 200}}

func (e *Engine) batch(ctx context.Context) error {
	var errs []error
	for _, in := range intakes {
		errs = append(errs, e.intakeBatch(ctx, in))
	}
	return errors.Join(errs...)
}

func (e *Engine) intakeBatch(ctx context.Context, in intake) error {
	for attempt := 0; attempt < 2; attempt++ {
		err := e.runBatch(ctx, in)
		if errors.Is(err, errIncidentClosed) {
			continue
		}
		return err
	}
	return nil
}

func (e *Engine) runBatch(ctx context.Context, in intake) error {
	tx, err := e.DB.Tx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	worker := *e
	worker.DB = tx.Client()
	revoked := false
	worker.intelStatus = func(ctx context.Context, db *ent.Client, id uuid.UUID, status, actor string) (bool, error) {
		changed, err := intel.ApplyStatus(ctx, db, id, status, actor)
		revoked = revoked || changed
		return changed, err
	}
	if err := worker.batchTx(ctx, tx, in); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if revoked && e.Intel != nil {
		e.Intel.Reload(ctx)
	}
	return nil
}

func (e *Engine) batchTx(ctx context.Context, tx *ent.Tx, in intake) error {
	source := alert.IntegrationIDNotNil()
	if !in.external {
		source = alert.IntegrationIDIsNil()
		if err := closurereview.ReopenContained(ctx, tx, e.intelStatus); err != nil {
			return err
		}
	}
	// 平台指令触发的告警挂在指令上，不组成事件：来源已知，发起与审批都有记录。
	// 登记的可信自动化来源同理，只有高危例外照常进关联
	pending, err := e.DB.Alert.Query().
		Where(alert.IncidentIDIsNil(), alert.CommandIDIsNil(), automation.Counted(), source).
		Order(ent.Asc(alert.FieldTs), ent.Asc(alert.FieldID)).
		Limit(in.limit).
		WithEvent().
		WithAsset().
		All(ctx)
	if err != nil || len(pending) == 0 {
		return err
	}
	if err := attemptoutcome.ReopenForPendingAlertsWithIntel(ctx, tx, e.SQL, pending, time.Now(), e.intelStatus); err != nil {
		return err
	}

	// 批内各归属桶（资产 + 容器）当前的 incident 与时间窗锚点，与库里的回查同一口径；批次边界不能改变关联语义。
	// 锚点只由有意义的告警（级别 ≥ 3 或确知的高危例外）或 incident 的第一条告警推进：低危重复照常并入、不续期，
	// 健康检查、巡检这类低危噪声撑不住一个 incident 无限延长，成了吞掉后来一切告警的黑洞
	type window struct {
		incident *ent.Incident
		anchor   time.Time
	}
	windows := map[string]window{}
	// 批内各资产已归属的告警，横向关联找源主机的 incident 时与库里已归属的一起比
	byPeer := map[uuid.UUID][]peerCandidate{}
	var owners map[string]*ent.Asset
	known := e.ruleCache(automation.KnownCritical)
	// 连接器告警撑不长第一方的 incident：否则它不断续期，就能一直挂在上面反复引发重研判
	own := map[uuid.UUID]bool{}
	renews := func(a *ent.Alert, incID uuid.UUID) bool {
		if a.Severity < 3 && !known(a.RuleID) {
			return false
		}
		if a.IntegrationID == nil {
			return true
		}
		if _, ok := own[incID]; !ok {
			own[incID] = e.hasOwn(ctx, incID)
		}
		return !own[incID]
	}
	graphs := map[uuid.UUID]*Graph{}
	created := map[uuid.UUID]bool{}
	assign := map[uuid.UUID][]uuid.UUID{}
	// 并入了新证据的 incident（研判按 evidence_at 判断是否待重研判），其中 urgent 是升级类、要立即重研判的
	evidence := map[uuid.UUID]bool{}
	urgent := map[uuid.UUID]bool{}
	crit := e.ruleCache(automation.Watch)
	ruleIn := map[string]bool{}
	// pairs 批内各 incident 已有的（规则, 资产）
	pairs := map[string]bool{}
	// 标题跟随最高级别的告警：maxSev 是各 incident 当前最高级别，titles 是批内要改写的标题
	maxSev := map[uuid.UUID]int16{}
	titles := map[uuid.UUID]string{}
	// 复发：byEntity 是批内同资产同规则同实体（精确键与粗键各一份）最近归属的 incident，seen 记各 incident 批内已有的实体
	byEntity := map[string]*ent.Incident{}
	seen := map[string]bool{}
	// siteSeen 批内各 incident 里按网站认的外部规则已有的最高级别。strict 收了这类高危告警的已有 incident：
	// 同级重复不会再唤起研判，选定之后若被并发改判良性就整批重来，不能让高危悄悄落进良性里
	siteSeen := map[string]int16{}
	strict := map[uuid.UUID]bool{}
	// 级别升高的已有 incident：清掉推送标记，研判后按新级别重新决定是否推送
	escalate := map[uuid.UUID]bool{}

	for _, al := range pending {
		// 有资产的按资产 + 容器分桶；未归属的连接器与 Suricata 告警按各自的来源范围分桶，其余沿用全局 unknown 桶。
		bucket := correlationBucket(al)
		// 高危（级别 ≥ 4 或确知的高危例外）不被老 incident 吸收：经血缘、横向证据、同一归属桶的时间窗并入，
		// 复发只认精确实体（同一 IOC、同一条命令行），不按粗键；血缘、横向与时间窗都不挂到 AI 已判良性的 incident 上——否则另开。
		// 精确实体的复发是 AI 看过的同一件事又来了（情报 IP 隔几小时扫一次），良性结论照样适用，仍并回
		high := al.Severity >= 4 || known(al.RuleID)

		key, coarse := recurKeys(al)
		if !e.RecurCoarse {
			coarse = ""
		}
		entity, coarseEntity := "", ""
		if key != "" && al.AssetID != nil {
			entity = al.AssetID.String() + "|" + originRule(al) + "|" + key
			if coarse != "" {
				coarseEntity = al.AssetID.String() + "|" + originRule(al) + "|~" + coarse
			}
		}

		// 没认出资产的连接器告警按网站认复发，见 siteScope
		site := siteScope(al)

		// 高危不按粗键复发：粗键置空，批内缓存与库里回查都只认精确键
		recurCoarse, recurCoarseKey := coarseEntity, coarse
		if high {
			recurCoarse, recurCoarseKey = "", ""
		}
		if owners == nil && al.AssetID != nil {
			if owners, err = e.addressOwners(ctx); err != nil {
				return err
			}
		}
		src := lateralSource(al, owners)

		// 进程血缘优先：父进程所在的 incident 就是这条告警的归属，
		// 攻击链因此能跨越时间窗——这是 XDR 区别于孤立告警系统的地方。
		// 其次是受害方证据：登录来源、入站对端唯一属于另一台纳管主机（跨组同样算），这台机器上的告警
		// 就是那台机器攻击故事的延续，直接并进源主机的 incident，不让本机的时间窗截走。
		// 超出时间窗后，同资产同规则同实体的复发并回仍未结案的 incident（跨度有上限）。
		// 本机没有故事可归时最后看源主机侧的连接记录：时间窗内有别的主机连过来，同样算横向。
		var inc *ent.Incident
		var lateralFrom *ent.Asset
		fresh := false
		if found, err := e.findByLineage(ctx, al); err == nil && !(high && benign(found)) {
			inc = found
		} else if found, err := e.findPeer(ctx, src, al.Ts, byPeer); err == nil {
			inc = found
			if src.ID != *al.AssetID {
				lateralFrom = src
			}
		} else if w, ok := windows[bucket]; ok && !al.Ts.Before(w.anchor) && al.Ts.Sub(w.anchor) <= e.Window && !(high && benign(w.incident)) {
			inc = w.incident
		} else if found, err := e.findWindow(ctx, al, high, renews); err == nil {
			inc = found
		} else if cached := cmp.Or(byEntity[entity], byEntity[recurCoarse]); cached != nil && al.Ts.Sub(cached.CreatedAt) <= e.RecurSpan {
			inc = cached
		} else if found, err := e.findRecurrence(ctx, al, key, recurCoarseKey); err == nil {
			inc = found
		} else if found, err := e.findSite(ctx, al, site, high); err == nil {
			inc = found
		} else if found, peer, err := e.findByLateral(ctx, al, byPeer); err == nil {
			inc = found
			lateralFrom = peer
		}
		if inc == nil {
			fresh = true
			create := e.DB.Incident.Create().
				SetGraph(json.RawMessage("{}")).
				SetTitle(e.title(al))
			if site != "" {
				create.SetSiteKey(siteKey(al, site)).SetSiteTs(al.Ts)
			}
			inc, err = create.Save(ctx)
			if err != nil {
				return err
			}
			created[inc.ID] = true
			maxSev[inc.ID] = al.Severity
		}
		if site != "" && high && !created[inc.ID] {
			strict[inc.ID] = true
		}
		if _, ok := maxSev[inc.ID]; !ok {
			if maxSev[inc.ID], err = e.maxSeverity(ctx, inc.ID); err != nil {
				return err
			}
		}
		escalated := al.Severity > maxSev[inc.ID]
		if escalated {
			maxSev[inc.ID] = al.Severity
			titles[inc.ID] = e.title(al)
			escalate[inc.ID] = true
		}
		// 窗口锚点：换了 incident 先清空（锚点在库里，回查自会找到）；有意义的告警与新建 incident 的第一条才推进。
		// 内部横向喷洒没有事件，说不清来自主机上哪个容器，不当锚点（库里回查同样排除，见 findWindow）
		if w := windows[bucket]; al.RuleID != sigma.RuleLateralSpray {
			if w.incident == nil || w.incident.ID != inc.ID {
				w = window{incident: inc}
				// 按网站并回的来源没有自己的锚点，与库里回查一样以开案时刻为准，切批在哪里结果都一样
				if inc.SiteTs != nil {
					w.anchor = *inc.SiteTs
				}
			}
			if fresh || renews(al, inc.ID) {
				w.anchor = al.Ts
			}
			windows[bucket] = w
		}
		if al.AssetID != nil && al.IntegrationID == nil {
			byPeer[*al.AssetID] = append(byPeer[*al.AssetID], peerCandidate{incident: inc, severity: al.Severity, ts: al.Ts})
		}
		// 已研判的 incident 收到新证据：记下时刻，研判引擎冷却到期后带新证据重新定性，旧结论在此之前继续有效。
		// 普通规则按（规则, 资产）认新证据：这台机器上这条规则已在 incident 里，再来多少次、换什么命令行都不算——
		// 健康检查、开发机上人和脚本的命令千变万化，按实体认会让 incident 每过冷却期就重研判一遍。
		// 重复的告警照常并入、计数，下次因别的证据重研判时一并带上。资产不明的认不出是不是同一台机器，照常算；
		// 连接器告警例外，同一 incident 里来源范围相同，按规则认就够。同一条规则来自不同来源（第一方与连接器）各算各的。
		// 高危例外规则仍按实体认：同一实体同一规则又来一次不算，换了实体（新命令行、新域名）要重新定性。
		// 升级类证据不等冷却：级别升高，或这个 incident 里头一回出现的高危例外规则（情报命中、拿凭据、抹痕迹、
		// 关防护、搞破坏，与可信来源的高危例外同一口径）。同一条高危规则再来只按普通新证据冷却，免得它自己成风暴。
		// 连接器告警不算升级类：换个规则名、抬个级别都由对方说了算，不能靠它绕过冷却。
		// 还没研判过的照样记：首次研判可能正在进行，完成时据此知道有没看过的证据
		seenKey := inc.ID.String() + "|" + entity
		ruleKey := inc.ID.String() + "|" + originRule(al)
		if escalated || crit(al.RuleID) && !ruleIn[ruleKey] && !e.ruleIn(ctx, inc.ID, al) {
			urgent[inc.ID] = urgent[inc.ID] || al.IntegrationID == nil
			evidence[inc.ID] = true
		}
		ruleIn[ruleKey] = true
		pairKey := ruleKey + "|"
		if al.AssetID != nil {
			pairKey += al.AssetID.String()
		}
		novel := func() bool {
			if site != "" {
				return e.siteNovel(ctx, al, site, inc.ID, siteSeen)
			}
			if !crit(al.RuleID) {
				return al.AssetID == nil && al.IntegrationID == nil || !pairs[pairKey] && !e.pairIn(ctx, inc.ID, al)
			}
			return entity == "" || !seen[seenKey] && !e.seenIn(ctx, inc.ID, al, key)
		}
		if inc.Status != "triaged" || novel() {
			evidence[inc.ID] = true
		}
		pairs[pairKey] = true
		if entity != "" {
			seen[seenKey] = true
			if e.RecurSpan > 0 {
				byEntity[entity] = inc
				if coarseEntity != "" {
					byEntity[coarseEntity] = inc
				}
			}
		}

		g, ok := graphs[inc.ID]
		if !ok {
			g = parseGraph(inc.Graph)
			graphs[inc.ID] = g
		}
		e.attach(ctx, g, al)
		// 横向移动在图上是一条主机到主机的边，攻击路径一眼可见
		if lateralFrom != nil && al.AssetID != nil && len(g.Nodes) < e.MaxGraphNodes {
			src := "asset:" + lateralFrom.ID.String()
			g.ensureNode(src, "asset", lateralFrom.Hostname)
			g.ensureEdge(src, "asset:"+al.AssetID.String(), "lateral")
		}
		assign[inc.ID] = append(assign[inc.ID], al.ID)
	}

	for incID, g := range graphs {
		// 先归属告警再记证据时刻：研判按「证据时刻晚于取上下文的时刻」认没看过的证据，反过来会漏
		if err := e.DB.Alert.Update().
			Where(alert.IDIn(assign[incID]...)).
			SetIncidentID(incID).
			Exec(ctx); err != nil {
			return err
		}
		now := time.Now()
		upd := e.DB.Incident.Update().Where(incident.IDEQ(incID)).SetGraph(g.raw())
		if !created[incID] {
			upd.Where(incident.StatusIn("open", "triaged"))
		}
		if strict[incID] {
			upd.Where(notBenign())
		}
		if evidence[incID] {
			upd.SetEvidenceAt(now).ClearClosureProposal()
		}
		if urgent[incID] {
			upd.SetUrgentAt(now)
		}
		if title, ok := titles[incID]; ok {
			upd.SetTitle(title)
		}
		if escalate[incID] {
			upd.ClearNotifiedAt()
		}
		n, err := upd.Save(ctx)
		if err != nil {
			return err
		}
		if n == 0 {
			return errIncidentClosed
		}
		// 正在研判的看不到这条高危，不能让它跟着旧快照的结论走：记成新证据，研判完再看一遍。
		// 上面已锁住这一行，研判要么已经开始、这里看得到，要么等提交后才开始、读得到这条告警
		if strict[incID] {
			// 锁住之后重新取时：等锁期间才开始的研判，快照可能比前面取的时刻还晚
			n, err := e.DB.Incident.Update().Where(incident.IDEQ(incID), incident.TriageStartedAtNotNil()).
				SetEvidenceAt(time.Now()).ClearClosureProposal().Save(ctx)
			if err != nil {
				return err
			}
			evidence[incID] = evidence[incID] || n > 0
		}
		kind := incidentstate.EvidenceUpdated
		if created[incID] {
			kind = incidentstate.Created
		}
		if created[incID] || evidence[incID] {
			if err := incidentstate.Record(ctx, tx, incID, kind, incidentstate.Origin{Kind: "system"}, ""); err != nil {
				return err
			}
		}
	}
	slog.Info("关联完成", "external", in.external, "alerts", len(pending), "incidents", len(graphs))
	return nil
}

// title incident 标题：告警规则标题 @ 主机名；平台自身告警未关联具体主机时不拼 @ unknown。
func (e *Engine) title(al *ent.Alert) string {
	if al.Edges.Asset != nil {
		return fmt.Sprintf("%s @ %s", e.alertTitle(al), al.Edges.Asset.Hostname)
	}
	if platformSelfRule(al.RuleID) {
		return e.alertTitle(al)
	}
	return fmt.Sprintf("%s @ unknown", e.alertTitle(al))
}

// ruleCache 本批次的高危例外判定（情报命中与高危战术/技术，见 automation.Watch / KnownCritical），按规则缓存
func (e *Engine) ruleCache(judge func(string, []*sigma.Rule) bool) func(ruleID string) bool {
	rules := e.Rules.Rules()
	cache := map[string]bool{}
	return func(ruleID string) bool {
		c, ok := cache[ruleID]
		if !ok {
			c = judge(ruleID, rules)
			cache[ruleID] = c
		}
		return c
	}
}

// hasOwn incident 里有没有第一方告警；查不了按有算，宁可另开一个也不替它续期
func (e *Engine) hasOwn(ctx context.Context, incID uuid.UUID) bool {
	ok, err := e.DB.Alert.Query().Where(alert.IncidentIDEQ(incID), alert.IntegrationIDIsNil()).Exist(ctx)
	return ok || err != nil
}

// ruleIn incident 里是否已有这条规则的告警；查不了按没有算，宁可多研判一次也不把高危压进冷却
func (e *Engine) ruleIn(ctx context.Context, incID uuid.UUID, al *ent.Alert) bool {
	ok, err := e.DB.Alert.Query().Where(alert.IncidentIDEQ(incID), sameRule(al)).Exist(ctx)
	return ok && err == nil
}

// pairIn incident 里是否已有这台资产上这条规则的告警；查不了按没有算，宁可多研判一次
func (e *Engine) pairIn(ctx context.Context, incID uuid.UUID, al *ent.Alert) bool {
	host := alert.AssetIDIsNil()
	if al.AssetID != nil {
		host = alert.AssetIDEQ(*al.AssetID)
	}
	ok, err := e.DB.Alert.Query().Where(alert.IncidentIDEQ(incID), sameRule(al), host).Exist(ctx)
	return ok && err == nil
}

// maxSeverity 已归属告警里的最高级别；没有已归属告警时返回最小值，任何告警都比它高。
func (e *Engine) maxSeverity(ctx context.Context, incID uuid.UUID) (int16, error) {
	top, err := e.DB.Alert.Query().
		Where(alert.IncidentIDEQ(incID)).
		Order(ent.Desc(alert.FieldSeverity)).
		First(ctx)
	if ent.IsNotFound(err) {
		return math.MinInt16, nil
	}
	if err != nil {
		return 0, err
	}
	return top.Severity, nil
}

// findByLineage 沿进程血缘上溯，找祖先进程已归属的 incident。
// 逐级向上查，中间进程没触发过告警也能连上更早的攻击起点。
func (e *Engine) findByLineage(ctx context.Context, al *ent.Alert) (*ent.Incident, error) {
	evt := al.Edges.Event
	if evt == nil || evt.ParentProcessGUID == nil {
		return nil, errNoLineage
	}

	guid := *evt.ParentProcessGUID
	for depth := 0; depth < maxLineageDepth; depth++ {
		// 该祖先进程自己触发过的告警，其 incident 就是归属
		ancestor, err := e.DB.Alert.Query().
			Where(
				alert.IncidentIDNotNil(),
				alert.HasEventWith(event.ProcessGUIDEQ(guid)),
				alert.HasIncidentWith(incident.StatusIn("open", "triaged")),
			).
			WithIncident().
			First(ctx)
		if err == nil {
			return ancestor.Edges.Incident, nil
		}

		// 这一级没告警，继续往上找它的父进程
		up, err := e.DB.Event.Query().
			Where(event.ProcessGUIDEQ(guid), event.ParentProcessGUIDNotNil()).
			First(ctx)
		if err != nil {
			return nil, errNoLineage
		}
		guid = *up.ParentProcessGUID
	}
	return nil, errNoLineage
}

// findByLateral 横向移动（源主机侧证据）：本机没有可归属的故事时，看时间窗内是否有别的
// 主机向本机发起过网络会话（sensor 流事件按源 IP 归属，conn_tuple 的
// 目的端是本机 IP），有则归并进对端的 incident（取法见 findPeer）。返回对端资产用于画图。
// 只在同组内找；跨组的横向只认受害方证据（lateralSource）。
// 连接器的告警与它报来的会话都不算：一条伪造的流就能把两台主机串进同一个 incident。
func (e *Engine) findByLateral(ctx context.Context, al *ent.Alert, batch map[uuid.UUID][]peerCandidate) (*ent.Incident, *ent.Asset, error) {
	if al.IntegrationID != nil || al.AssetID == nil || al.Edges.Asset == nil {
		return nil, nil, errNoLateral
	}
	since := al.Ts.Add(-e.Window)
	group := asset.GroupIDIsNil()
	if al.Edges.Asset.GroupID != nil {
		group = asset.GroupIDEQ(*al.Edges.Asset.GroupID)
	}
	peers, err := e.DB.Asset.Query().Where(group, asset.IDNEQ(*al.AssetID)).IDs(ctx)
	if err != nil || len(peers) == 0 {
		return nil, nil, errNoLateral
	}
	for _, ip := range al.Edges.Asset.IPAddrs {
		conns, err := e.DB.Event.Query().
			Where(
				event.TsGTE(since),
				event.TsLTE(al.Ts),
				event.AssetIDIn(peers...),
				event.SourceNEQ(connector.Source),
				event.ConnTupleContains(">"+ip+":"),
			).
			WithAsset().
			Order(ent.Desc(event.FieldTs)).
			Limit(5).
			All(ctx)
		if err != nil {
			continue
		}
		for _, c := range conns {
			if inc, err := e.findPeer(ctx, c.Edges.Asset, al.Ts, batch); err == nil {
				return inc, c.Edges.Asset, nil
			}
		}
	}
	return nil, nil, errNoLateral
}

func (e *Engine) attach(ctx context.Context, g *Graph, al *ent.Alert) {
	// 风暴防线：图触顶后只累加溢出计数，不再无限膨胀
	if len(g.Nodes) >= e.MaxGraphNodes {
		g.Overflow++
		return
	}

	assetNode := ""
	if al.AssetID != nil {
		assetNode = "asset:" + al.AssetID.String()
		hostname := "unknown"
		if al.Edges.Asset != nil {
			hostname = al.Edges.Asset.Hostname
		}
		g.ensureNode(assetNode, "asset", hostname)
	}

	alertNode := "alert:" + al.ID.String()
	g.ensureNode(alertNode, "alert", e.alertTitle(al))

	if evt := al.Edges.Event; evt != nil {
		id, typ, label := eventNode(evt)
		g.ensureNode(id, typ, label)
		if assetNode != "" {
			g.ensureEdge(assetNode, id, "hosts")
		}
		g.ensureEdge(id, alertNode, "triggered")

		// 父进程入图，攻击链在图上就是一串 spawned 边
		if evt.ParentProcessGUID != nil {
			parent := "process:" + evt.ParentProcessGUID.String()
			g.ensureNode(parent, "process", e.processName(ctx, *evt.ParentProcessGUID))
			g.ensureEdge(parent, id, "spawned")
			if assetNode != "" {
				g.ensureEdge(assetNode, parent, "hosts")
			}
		}
	} else if assetNode != "" {
		g.ensureEdge(assetNode, alertNode, "triggered")
	}
}

// processName 查进程 GUID 对应的名字，用于给图上的父进程节点打标签。
func (e *Engine) processName(ctx context.Context, guid uuid.UUID) string {
	evt, err := e.DB.Event.Query().Where(event.ProcessGUIDEQ(guid)).First(ctx)
	if err != nil {
		return "process"
	}
	return processLabel(evt)
}

func (e *Engine) ruleTitle(ruleID string) string {
	if title := e.Rules.TitleOf(ruleID); title != "" {
		return title
	}
	return ruleID
}

// OCSF class：网络活动 / DNS 活动，其余按端点事件处理
const (
	classFileActivity    = 1001
	classProcessActivity = 1007
	classNetworkActivity = 4001
	classDNSActivity     = 4003
)

// eventNode 事件在图上的节点：端点事件画成进程，网络事件画成连接，
// 没有进程上下文的文件事件画成文件，连接器检测画成连接或发现。同一进程/连接/文件的多条告警共用一个节点，靠 id 去重。
func eventNode(evt *ent.Event) (id, typ, label string) {
	if evt.Source == connector.Source && evt.ClassUID == connector.ClassDetectionFinding {
		id = "event:" + evt.ID.String()
		typ, label = connectorNode(evt)
		if typ == "connection" && evt.ConnTuple != nil {
			id = "conn:" + *evt.ConnTuple
		}
		return id, typ, label
	}
	if evt.ClassUID == classNetworkActivity || evt.ClassUID == classDNSActivity || evt.Source == "suricata" {
		id = "event:" + evt.ID.String()
		if evt.ConnTuple != nil {
			id = "conn:" + *evt.ConnTuple
		}
		return id, "connection", connLabel(evt)
	}

	id = "event:" + evt.ID.String()
	if evt.ProcessGUID != nil {
		id = "process:" + evt.ProcessGUID.String()
	} else if path := bareFilePath(evt); path != "" {
		return "file:" + path, "file", path
	}
	return id, "process", processLabel(evt)
}

// bareFilePath 没有进程上下文的文件事件（inotify 路径只报路径与动作）返回文件路径，其余返回空。
// 这类事件画成进程会只剩一个兜底标签 "process"，看不出发生在哪个文件上。
func bareFilePath(evt *ent.Event) string {
	var raw struct {
		Process struct {
			Name string `json:"name"`
		} `json:"process"`
		File struct {
			Path string `json:"path"`
		} `json:"file"`
	}
	if evt.ClassUID != classFileActivity || json.Unmarshal(evt.Raw, &raw) != nil || raw.Process.Name != "" {
		return ""
	}
	return raw.File.Path
}

func connLabel(evt *ent.Event) string {
	var raw struct {
		Query struct {
			Hostname string `json:"hostname"`
		} `json:"query"`
		TLS struct {
			SNI string `json:"sni"`
		} `json:"tls"`
		DstEndpoint struct {
			IP       string `json:"ip"`
			Port     int    `json:"port"`
			Hostname string `json:"hostname"`
		} `json:"dst_endpoint"`
	}
	if json.Unmarshal(evt.Raw, &raw) != nil {
		return "connection"
	}
	// 域名比 IP 有信息量，优先展示；agent 按自己看到的 DNS 应答给出站连接回填了域名
	switch {
	case raw.Query.Hostname != "":
		return "DNS " + raw.Query.Hostname
	case raw.TLS.SNI != "":
		return raw.TLS.SNI
	case raw.DstEndpoint.Hostname != "":
		return fmt.Sprintf("%s:%d", raw.DstEndpoint.Hostname, raw.DstEndpoint.Port)
	case raw.DstEndpoint.IP != "":
		return fmt.Sprintf("%s:%d", raw.DstEndpoint.IP, raw.DstEndpoint.Port)
	default:
		return "connection"
	}
}

// processLabel 进程名与 pid；在容器里的前面加容器名，同名进程分得清在哪个容器
func processLabel(evt *ent.Event) string {
	var raw struct {
		Process struct {
			PID  *int64 `json:"pid"`
			Name string `json:"name"`
		} `json:"process"`
		Container struct {
			UID     string `json:"uid"`
			Name    string `json:"name"`
			Runtime string `json:"runtime"`
		} `json:"container"`
	}
	if json.Unmarshal(evt.Raw, &raw) != nil || raw.Process.Name == "" {
		return "process"
	}
	label := raw.Process.Name
	if raw.Process.PID != nil {
		label = fmt.Sprintf("%s (%d)", raw.Process.Name, *raw.Process.PID)
	}
	if c := raw.Container; c.UID != "" {
		label = cmp.Or(c.Name, c.Runtime+" "+c.UID) + "/" + label
	}
	return label
}
