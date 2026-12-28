package ingest

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"openxdr/server/internal/authevents"
	"openxdr/server/internal/automation"
	"openxdr/server/internal/cmdorigin"
	"openxdr/server/internal/connector"
	"openxdr/server/internal/eventarchive"
	"openxdr/server/internal/eventpart"
	"openxdr/server/internal/graphqueue"
	"openxdr/server/internal/identity"
	"openxdr/server/internal/intel"
	"openxdr/server/internal/sigma"
	"openxdr/server/internal/sshkeys"
	"openxdr/server/internal/suppress"
	"openxdr/server/internal/temporal"
)

type Metrics interface {
	Processed(source string, duplicate bool, alerts int, elapsed time.Duration)
	Failed(stage string)
}

type Processor struct {
	DB          *sql.DB
	Temporal    *temporal.Store
	Rules       sigma.Catalog
	Suppress    *suppress.Store
	Intel       *intel.Store
	DedupWindow time.Duration
	Metrics     Metrics
	// Archive 是冷归档判重（分区被切走后的重放）；nil = 不启用，行为与改动前一致。
	// 由 main.go 按 EVENT_ARCHIVE_DEDUP 注入，见 archive.go。
	Archive ArchiveDedup
}

// EnsureSchema 创建事务处理状态。temporal_matches 是已消费命中的持久记录，
// 不能在事件仍保留时清空，否则迟到回看可能重复生成告警。lateral_evidence 是内部横向喷洒的受害方证据（见 lateral_spray.go）。
// 指向事件的列都不建外键：分区表的唯一约束必须含 ts，删除级联由 eventpart 的触发器与分区退役负责。
func EnsureSchema(ctx context.Context, db *sql.DB) error {
	_, err := db.ExecContext(ctx, `
CREATE TABLE IF NOT EXISTS alert_dedup_state (
  fingerprint text PRIMARY KEY,
  alert_id uuid NOT NULL,
  first_ts timestamptz NOT NULL,
  last_ts timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS alert_dedup_last_ts ON alert_dedup_state(last_ts);
CREATE TABLE IF NOT EXISTS temporal_matches (
 rule_id text NOT NULL,
 event_id uuid NOT NULL,
 PRIMARY KEY(rule_id,event_id)
);
CREATE INDEX IF NOT EXISTS temporal_matches_event ON temporal_matches(event_id);
CREATE TABLE IF NOT EXISTS lateral_evidence (
 event_id uuid PRIMARY KEY,
 src_asset uuid NOT NULL,
 victim_asset uuid NOT NULL,
 ts timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS lateral_evidence_src_ts ON lateral_evidence(src_asset, ts);
-- 受害方看到的来源地址：自主响应在受害主机上封锁的就是它，资产登记的地址里有 docker 网桥这类不能封的
ALTER TABLE lateral_evidence ADD COLUMN IF NOT EXISTS src_ip text;
-- 连接器事件产出或折叠进了哪些告警，供集成按事件 ID 回查；告警的 event_id 只留首条
CREATE TABLE IF NOT EXISTS connector_event_alerts (
 event_id uuid NOT NULL,
 alert_id uuid NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
 ts timestamptz NOT NULL,
 PRIMARY KEY(event_id,alert_id)
);
CREATE INDEX IF NOT EXISTS connector_event_alerts_alert ON connector_event_alerts(alert_id);
CREATE INDEX IF NOT EXISTS connector_event_alerts_ts ON connector_event_alerts(ts);`)
	if err != nil {
		return err
	}
	if err := temporal.EnsureSchema(ctx, db); err != nil {
		return err
	}
	if err := identity.EnsureSchema(ctx, db); err != nil {
		return err
	}
	if err := authevents.EnsureSchema(ctx, db); err != nil {
		return err
	}
	return graphqueue.EnsureSchema(ctx, db)
}

func (p *Processor) Process(ctx context.Context, e Envelope) error {
	return p.ProcessBatch(ctx, []Envelope{e})
}

// ProcessBatch 按接收顺序处理整批，在同一事务内提交事件及所有派生状态。
func (p *Processor) ProcessBatch(ctx context.Context, events []Envelope) (err error) {
	if len(events) == 0 {
		return nil
	}
	defer func() {
		if err != nil && p.Metrics != nil {
			p.Metrics.Failed("process")
		}
	}()
	for _, e := range events {
		if err := e.Validate(); err != nil {
			return err
		}
	}
	var snapshot *temporal.Snapshot
	if p.Temporal != nil {
		snapshot = p.Temporal.Current()
		if snapshot == nil {
			return fmt.Errorf("时序规则已配置但没有有效快照")
		}
	}
	begun := time.Now()
	tx, err := p.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := p.lockReferenceDays(ctx, tx, events, snapshot); err != nil {
		return err
	}
	boundary, err := connectorBoundary(ctx, tx, events)
	if err != nil {
		return err
	}
	type result struct {
		elapsed      time.Duration
		duplicate    bool
		alerts       int
		skipped      []string
		omittedIntel int
	}
	results := make([]result, len(events))
	for i, e := range events {
		started := time.Now()
		envelopes, external, err := p.prepareEvents(ctx, tx, e, boundary)
		if err != nil {
			return err
		}
		skipDetection := false
		if e.Source == "av" {
			envelopes, external, skipDetection, err = avHit(ctx, tx, e)
			if err != nil {
				return err
			}
		}
		results[i].duplicate = true
		for _, item := range envelopes {
			stored, n, skipped, err := p.store(ctx, tx, item, snapshot, external, &results[i].omittedIntel, skipDetection)
			if err != nil {
				return err
			}
			results[i].duplicate = results[i].duplicate && !stored
			results[i].alerts += n
			results[i].skipped = append(results[i].skipped, skipped...)
		}
		results[i].elapsed = time.Since(started)
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	// 仅提交成功才计入成功数。单事件耗时只算它自己的处理，不含等同批其他事件与提交——
	// 否则批越大数越大，与「单事件处理耗时」的口径和告警阈值对不上；整批（含取锁与提交）另记一份。
	if metrics, ok := p.Metrics.(interface{ Batch(int, time.Duration) }); ok {
		metrics.Batch(len(events), time.Since(begun))
	}
	for i, r := range results {
		e := events[i]
		if r.omittedIntel > 0 {
			slog.Warn("连接器事件情报命中超限", "event", e.ID, "omitted", r.omittedIntel)
		}
		if p.Metrics == nil {
			continue
		}
		p.Metrics.Processed(e.Source, r.duplicate, r.alerts, r.elapsed)
		for range r.omittedIntel {
			p.Metrics.Failed("connector_intel_truncated")
		}
		if metrics, ok := p.Metrics.(interface{ TemporalSkipped(string) }); ok {
			for _, reason := range r.skipped {
				metrics.TemporalSkipped(reason)
			}
		}
	}
	return nil
}

// prepareEvents 在同一消费事务内复核归属。已归档的连接器事件不再派生告警。
func (p *Processor) prepareEvents(ctx context.Context, tx *sql.Tx, e Envelope, boundary time.Time) ([]Envelope, *intel.Hit, error) {
	if e.Connector != nil {
		if !e.Timestamp.After(boundary) {
			_, found, err := eventarchive.LocateTx(ctx, tx, e.ID)
			if errors.Is(err, eventarchive.ErrLocatorIncomplete) {
				p.archiveFailOpen("lookup", e.ID, eventarchive.ErrLocatorIncomplete)
			} else if err != nil || found {
				return nil, nil, err
			}
		}
		item, hit, err := connectorHit(ctx, tx, e)
		return []Envelope{item}, hit, err
	}
	e, err := flowAsset(ctx, tx, e)
	if err != nil {
		return nil, nil, err
	}
	return suricataHit(ctx, tx, e)
}

// store 在调用方事务内落一条事件并产出告警；事件已存在（重传）时返回 stored=false。
func (p *Processor) store(ctx context.Context, tx *sql.Tx, e Envelope, snapshot *temporal.Snapshot, external *intel.Hit, omittedIntel *int, skipDetection bool) (stored bool, alerts int, temporalSkipped []string, err error) {
	// 同一身份的认证写入先串行，避免并发失败和成功都看不到对方未提交的事件。
	if authEntity(e) {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`,
			"auth-sequence|"+e.AssetID.String()+"|"+e.Username); err != nil {
			return false, 0, nil, err
		}
	}
	// 冷归档判重：分区被 `eventarchive swap` 切走之后，这条事件在 events 里已经没有行了，
	// 下面的 INSERT ... ON CONFLICT 看不到它，迟到/重传会被当成新事件重新入库、重新检测。
	//
	// 为什么是「先查后插」而不是「插入后再删」：插入再删有一段窗口让行重新可见（并可能被
	// 并发读到），而且检测副作用（告警、时序命中、身份观测）已经发生，删掉事件行并不能回滚
	// 它们；先查则命中时一次都不落库，幂等是由「不写」实现的，不是由「写完再撤销」实现的。
	// 查询只在时间闸门命中时才发（见 archivedBefore），代价压在罕见的重传路径上。
	//
	// 竞态分析：
	//   - 并发重传同一条事件仍由下面的 INSERT ... ON CONFLICT 兜底，本检查不承担并发去重。
	//   - 与 Swap 并发：RewriteDay 在事务里先对该日分区加 SHARE 锁再重建；冷块早在
	//     shadow + verify 阶段就写好了，与切换本身无关。所以 Archived 读到的是切换前或
	//     切换后的确定状态，两种落点都不丢事件：
	//     读到「已归档」→ 本次不入库，而该日分区随后也只会移走这一行（本来就不该留在热表）；
	//     读到「不在归档」→ 这条事件不在 run 口径内（类别/来源之外，或仍被 pin 在热表里），
	//     Swap 不会移走它，插入照常成立。只有「口径内、未 pin、闸门通过之后恰好被同一次
	//     切换带走」这一瞬间的插入会随分区重建消失，它的副本仍在冷块里，下一次重传会被判为
	//     已归档——数据不丢，也不会有第二种结果。
	//   - 闸门边界有 60 秒缓存：刚归档/刚切走的时段最多 60 秒内仍可能被判成「不在归档」，
	//     后果与接线前一样（重复入库 + 告警去重窗口吸收），不会反过来丢事件（见 CachedArchive）。
	if e.Connector == nil && p.archivedBefore(ctx, e) {
		return false, 0, nil, nil
	}
	// R1 引用生命周期锁已由 ProcessBatch 在事务开头按整批取齐（见 lockReferenceDays）。
	// 不写冲突列：分区表主键是 (id, ts)，老表是 id。稳定 ID 由含时间戳的来源字段算出，同一 id 必是同一 ts，两者等价
	result, err := tx.ExecContext(ctx, `INSERT INTO events
  (id, ts, class_uid, source, asset_id, process_guid, parent_process_guid, username, conn_tuple, raw)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb)
ON CONFLICT DO NOTHING`, e.ID, e.Timestamp, e.ClassUID, e.Source,
		nullUUID(e.AssetID), nullUUID(e.ProcessGUID), nullUUID(e.ParentProcessGUID),
		nullString(e.Username), nullString(e.ConnTuple), string(e.Raw))
	if err != nil {
		return false, 0, nil, fmt.Errorf("事件落库: %w", err)
	}
	if inserted, _ := result.RowsAffected(); inserted == 0 {
		return false, 0, nil, nil
	}
	// 没认出资产的连接器流量推断不出依赖，不必排队
	if e.Connector == nil || e.AssetID != nil {
		if err := graphqueue.Capture(ctx, tx, e.ID, e.Timestamp, e.ClassUID); err != nil {
			return false, 0, nil, err
		}
	}

	if (e.ClassUID == 3002 || e.ClassUID == 100001) && e.AssetID != nil && *e.AssetID != uuid.Nil {
		if err := authevents.Record(ctx, tx, e.ID, *e.AssetID, e.Timestamp, e.ClassUID, e.Source, e.AssetOS, e.Username, e.Raw); err != nil {
			return false, 0, nil, err
		}
	}
	if e.Source == "agent" && e.ClassUID == 3002 && e.AssetID != nil {
		if err := identity.ObserveWindows(ctx, tx, e.ID); err != nil {
			return false, 0, nil, err
		}
		if err := identity.ObserveLinuxLogin(ctx, tx, e.ID); err != nil {
			return false, 0, nil, err
		}
		if err := sshkeys.RecordLogin(ctx, tx, *e.AssetID, e.Raw, e.Timestamp); err != nil {
			return false, 0, nil, err
		}
	}
	if e.Source == "agent" && e.ClassUID == 5001 && e.AssetID != nil {
		if err := identity.ObserveLinuxAccounts(ctx, tx, e.ID); err != nil {
			return false, 0, nil, err
		}
	}
	var raw map[string]any
	if json.Unmarshal(e.Raw, &raw) != nil {
		raw = map[string]any{}
	}
	delete(raw, "unmapped")
	// 清单里的邻居与虚拟机是主机知道的别人，不是它的行为：不拿去匹配规则和情报，
	// 否则邻居表里有个地址就等于连过它
	if device, ok := raw["device"].(map[string]any); ok && e.ClassUID == 5001 {
		delete(device, "network")
	}
	sigma.WithActor(raw, e.Username)
	if skipDetection {
		return true, 0, nil, nil
	}
	var baseHits []*sigma.Rule
	if snapshot != nil {
		baseHits = snapshot.EvaluateBase(e.ClassUID, e.AssetOS, raw)
		if overlay, ok := p.Rules.(*sigma.Overlay); ok {
			baseHits = append(baseHits, overlay.EvaluateCustom(e.ClassUID, e.AssetOS, raw)...)
		}
	} else {
		baseHits = p.Rules.Evaluate(e.ClassUID, e.AssetOS, raw)
	}
	var observation temporal.Observation
	// 跨事件合成会混合不同信任来源，连接器只参与单事件检测。
	if snapshot != nil && e.Connector == nil {
		ids := snapshot.CandidateRules(e.ClassUID, e.AssetOS, raw, baseHits)
		if len(ids) > 0 {
			observation, err = snapshot.Observe(ctx, tx, e.ID, ids)
			if err != nil {
				return false, 0, nil, err
			}
			temporalSkipped = observation.Skipped
		}
	}
	// 时序规则已经拿到了完整命中；被禁用的内置规则到这里才拿掉，不再单独出告警
	if overlay, ok := p.Rules.(*sigma.Overlay); ok && snapshot != nil {
		baseHits = overlay.DropDisabled(baseHits)
	}
	iocs := p.Intel.Match(raw, e.Timestamp)
	if e.Connector != nil && len(iocs) > connectorIntelLimit {
		*omittedIntel = len(iocs) - connectorIntelLimit
		iocs = topConnectorIntel(iocs)
	}
	hits := intel.Detections(baseHits, iocs)
	if external != nil {
		hits = append(hits, *external)
	}
	var from origin
	if len(hits) > 0 && e.Connector == nil {
		if from.command, err = cmdorigin.Of(ctx, tx, raw, e.AssetID, e.Timestamp); err != nil {
			return false, 0, nil, err
		}
		// 平台指令优先：指令拉起的进程也在某次登录会话里，但发起与审批都有记录，挂在指令上更准
		if from.command == nil && e.Source == "agent" {
			if from.automation, err = automation.Of(ctx, tx, raw, e.AssetID, e.Timestamp); err != nil {
				return false, 0, nil, err
			}
			from.healthcheck = automation.Healthcheck(raw)
		}
	}
	var lineage []map[string]any
	if len(hits) > 0 && suppress.HasLineage(e.ClassUID) && p.Suppress != nil && p.Suppress.NeedsLineage() {
		lineage = suppress.ResolveLineage(ctx, tx, e.AssetID, e.ParentProcessGUID, e.Timestamp, raw)
	}
	// alerted 这条事件产出了进关联的告警（来源已知的不算），内部横向喷洒据此认「被告警命中的入站」
	alerted := false
	for _, hit := range hits {
		if p.Suppress.SuppressedWithLineage(hit.RuleID, e.AssetID, raw, lineage, e.Timestamp) {
			continue
		}
		hitFrom := from
		hitFrom.watch = (from.automation != nil || from.healthcheck) && automation.Watch(hit.RuleID, baseHits)
		created, err := p.upsertAlert(ctx, tx, e, hit, hitFrom)
		if err != nil {
			return false, 0, nil, err
		}
		if created {
			alerts++
		}
		alerted = alerted || from.command == nil && (from.automation == nil && !from.healthcheck || hitFrom.watch)
	}
	if e.Connector != nil {
		return true, alerts, nil, nil
	}
	n, err := p.authSequence(ctx, tx, e, authStatus(raw))
	if err != nil {
		return false, 0, nil, err
	}
	alerts += n
	sprayed, err := p.lateralSpray(ctx, tx, e, raw, alerted)
	if err != nil {
		return false, 0, nil, err
	}
	if sprayed {
		alerts++
	}
	for _, match := range observation.Matches {
		created, err := p.temporalAlert(ctx, tx, match)
		if err != nil {
			return false, 0, nil, err
		}
		if created {
			alerts++
		}
	}
	return true, alerts, temporalSkipped, nil
}

// origin 告警的已知来源：平台指令、登记的可信自动化或容器健康检查（watch 为高危例外，仍进关联与研判）
type origin struct {
	command     *uuid.UUID
	automation  *uuid.UUID
	healthcheck bool
	watch       bool
}

// lockReferenceDays 在整批事务开头一次取齐本事务要写的全部事件引用（alerts / temporal_evidence /
// 已出告警的时序锚点）所涉 UTC 日的共享生命周期锁（R1）。锁内插入事件与引用，与同日 swap / retire /
// 到期清理的排他锁互斥：要么引用先落定（swap 的锁内重读把目标行判为 pin 留热），要么破坏性操作先做完
// （本事务等它提交后按「热行缺失 → 冷层物化补链」继续，见 upsertAlert / temporal / EnsureHotEvents）。
//
// 整批一条语句、按 UTC 日升序取（升序是全局锁序，与按日升序取排他锁的一方互相不成环）：
// 逐条事件各取一次既多一次往返，批内日期乱序时取锁顺序也不再升序。
//   - 无时序规则：引用只有事件自身（sigma / 情报 / 时序告警的 event_id 都是刚插入的这条），锁事件所在日；
//   - 有时序规则：时序候选与锚点可能落在 e.Timestamp ± MaxWindow 内的任何一天（窗口不超过 24 小时，
//     两端加中点就覆盖了区间内每一天），一次把整段锁齐。归档只覆盖 min-age 之外的老日子，
//     常规流量锁的是新日子，与 swap 天然错开；只有迟到事件会在老日子上排队，这正是要保护的对象。
//
// Suricata 派生的信封与原事件同一时间戳，按外层事件算即可。之后各写入点再取同日锁是幂等的。
func (p *Processor) lockReferenceDays(ctx context.Context, tx *sql.Tx, events []Envelope, snapshot *temporal.Snapshot) error {
	// authSequence 对迟到登录失败固定向后回看 10 分钟，锁日窗口须至少覆盖它以保持全局升序锁序
	window := 10 * time.Minute
	if snapshot != nil && snapshot.MaxWindow() > window {
		window = snapshot.MaxWindow()
	}
	ts := make([]time.Time, 0, 3*len(events))
	for _, e := range events {
		ts = append(ts, e.Timestamp.Add(-window), e.Timestamp, e.Timestamp.Add(window))
	}
	return eventpart.LifecycleLockShared(ctx, tx, ts...)
}

func (p *Processor) upsertAlert(ctx context.Context, tx *sql.Tx, e Envelope, hit intel.Hit, from origin) (bool, error) {
	// R1 引用写入点：alerts.event_id 是 PinnedIDs 的第一支。先取目标事件归属日的共享
	// 生命周期锁（store 的入口已随 ±时序窗口取齐，这里幂等补上独立调用场景），再锁内
	// 重读目标热行——本事务刚插入的事件必命中（接入热路径零行为差异）；独立路径遇到
	// 热行缺失时由 EnsureHotEvents 从冷层物化回热表再写引用，物化不了（冷层也没有 /
	// 定位状态说不清 / 块损坏）就返回错误让整个引用事务失败，不提交悬空引用。
	// 没有事件的合成告警（内部横向喷洒）不引用事件，跳过
	if e.ID != uuid.Nil {
		if err := eventpart.LifecycleLockShared(ctx, tx, e.Timestamp); err != nil {
			return false, err
		}
		if err := eventarchive.EnsureHotEvents(ctx, tx, e.ID); err != nil {
			return false, err
		}
	}
	fingerprint := alertFingerprint(e, hit, from)
	// 同一指纹的所有集群节点在事务内串行，窗口判断与告警计数不会竞争。
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, fingerprint); err != nil {
		return false, err
	}
	var alertID uuid.UUID
	var first time.Time
	var incStatus string
	err := tx.QueryRowContext(ctx, `SELECT d.alert_id, d.first_ts, COALESCE(i.status, '')
FROM alert_dedup_state d
JOIN alerts a ON a.id = d.alert_id
LEFT JOIN incidents i ON i.id = a.incident_id
WHERE d.fingerprint=$1`, fingerprint).
		Scan(&alertID, &first, &incStatus)
	// 内部横向喷洒按自己的回看窗口去重：一轮喷洒常常持续几十分钟，不按通用窗口切成多条
	window := p.DedupWindow
	if hit.RuleID == sigma.RuleLateralSpray {
		window = SprayWindow
	}
	// 原告警所在事件已结案（closed / authorized / false_positive）时打破去重，建新告警重新进关联与研判，不把新命中折叠进已结案事件
	if err == nil && incStatus != "closed" && incStatus != "authorized" && incStatus != "false_positive" && !e.Timestamp.Before(first) && e.Timestamp.Sub(first) < window {
		if _, err := tx.ExecContext(ctx, `UPDATE alerts SET count=count+1, last_ts=GREATEST(COALESCE(last_ts,ts),$2) WHERE id=$1`, alertID, e.Timestamp); err != nil {
			return false, err
		}
		// 指纹只到规则加主机，研判之后并进来的命中可能是研判没看过的另一条命令：
		// 记成新证据让研判重看，不然事件既不重研判、也进不了良性结案，就此挂住（同 dedup.Deduper.Flush）
		// 首次研判进行中（还是 open）并进来的命中同样要记：研判落库的 triaged_at 是开始时刻，晚到的命中它没看过
		if _, err := tx.ExecContext(ctx, `UPDATE incidents i SET evidence_at=now(), closure_proposal=NULL FROM alerts a
WHERE a.id=$1 AND i.id=a.incident_id AND (
  i.status='triaged' AND i.triaged_at<$2 AND (i.evidence_at IS NULL OR i.evidence_at<=i.triaged_at) OR
  i.status='open' AND i.triage_started_at IS NOT NULL AND (i.evidence_at IS NULL OR i.evidence_at<i.triage_started_at))`, alertID, e.Timestamp); err != nil {
			return false, err
		}
		_, err = tx.ExecContext(ctx, `UPDATE alert_dedup_state SET last_ts=GREATEST(last_ts,$2) WHERE fingerprint=$1`, fingerprint, e.Timestamp)
		if err != nil {
			return false, err
		}
		return false, linkConnector(ctx, tx, e, alertID)
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}

	var integration, group *uuid.UUID
	if e.Connector != nil {
		integration, group = &e.Connector.IntegrationID, &e.Connector.GroupID
	} else if e.AV != nil {
		// AV 结论由集成提交：告警记下集成与组，按第三方证据只提出处置、不自动执行
		integration, group = &e.AV.IntegrationID, &e.AV.GroupID
	}
	alertID = uuid.Must(uuid.NewV7())
	if _, err := tx.ExecContext(ctx, `INSERT INTO alerts
  (id, ts, rule_id, severity, event_id, asset_id, count, last_ts, command_id, automation_id, automation_watch, healthcheck, detail, integration_id, group_id)
VALUES ($1,$2,$3,$4,$5,$6,1,$2,$7,$8,$9,$10,$11,$12,$13)`, alertID, e.Timestamp, hit.RuleID, hit.Severity, nullUUID(&e.ID), nullUUID(e.AssetID),
		nullUUID(from.command), nullUUID(from.automation), from.watch, from.healthcheck, nullString(hit.Detail), integration, group); err != nil {
		return false, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO alert_dedup_state(fingerprint,alert_id,first_ts,last_ts)
VALUES($1,$2,$3,$3) ON CONFLICT(fingerprint) DO UPDATE
SET alert_id=EXCLUDED.alert_id, first_ts=EXCLUDED.first_ts, last_ts=EXCLUDED.last_ts`, fingerprint, alertID, e.Timestamp)
	if err != nil {
		return false, err
	}
	return true, linkConnector(ctx, tx, e, alertID)
}

func authStatus(raw map[string]any) int {
	v, _ := raw["status_id"].(float64)
	return int(v)
}

func nullUUID(id *uuid.UUID) any {
	if id == nil || *id == uuid.Nil {
		return nil
	}
	return *id
}

func nullString(v string) any {
	if v == "" {
		return nil
	}
	return v
}

// maxFingerprint 去重表以指纹为主键，PostgreSQL 单个索引项上限约 2700 字节；文件路径最长 4096 字节，
// 直接当主键会让整个落库事务失败，事件反复重投也过不去。超长的保留开头便于排查，其余取摘要
const maxFingerprint = 1024

func alertFingerprint(e Envelope, hit intel.Hit, from origin) string {
	fingerprint := rawFingerprint(e, hit, from)
	if len(fingerprint) <= maxFingerprint {
		return fingerprint
	}
	sum := sha256.Sum256([]byte(fingerprint))
	return strings.ToValidUTF8(fingerprint[:maxFingerprint/2], "") + "|sha256:" + hex.EncodeToString(sum[:])
}

func rawFingerprint(e Envelope, hit intel.Hit, from origin) string {
	fingerprint := hit.RuleID + "|" + e.PartitionKey
	if e.Connector != nil {
		fingerprint += "|connector:" + e.Connector.IntegrationID.String()
		if strings.HasPrefix(hit.RuleID, connector.RulePrefix) {
			// 级别由来源逐条给出，高危不能折叠进先到的低危
			fingerprint += e.FingerprintSuffix + "|" + strconv.Itoa(int(hit.Severity))
		}
		return fingerprint
	}
	fingerprint += e.FingerprintSuffix
	if hit.RuleID == sigma.RuleBruteforceSuccess {
		fingerprint += "|" + e.Username
	}
	// 指令触发的告警单独去重：否则之后同规则的真实命中会被并进这条「已知来源」的告警里
	if from.command != nil {
		fingerprint += "|cmd:" + from.command.String()
	}
	// 可信来源同理：并进去的真实命中会跟着不进关联
	if from.automation != nil {
		fingerprint += "|auto:" + from.automation.String()
	}
	if from.healthcheck {
		fingerprint += "|healthcheck"
	}
	return fingerprint
}
