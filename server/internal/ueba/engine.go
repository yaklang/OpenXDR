// Package ueba 行为基线：新进程首次出现检测。
//
// 只做"首次出现"这一种——它的信噪比最高。基线是 (资产, 可执行文件路径) 组合，
// 首次入表即首次出现。学习期按资产从基线里最早一条记录起算：新资产、新部署、
// 服务重启都先安静学习，满期后再告警，不需要任何额外状态就避开了告警风暴。
package ueba

import (
	"context"
	"encoding/json"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/event"
	"openxdr/server/ent/processbaseline"
	"openxdr/server/internal/automation"
	"openxdr/server/internal/cmdorigin"
	"openxdr/server/internal/sigma"
	"openxdr/server/internal/suppress"
)

// OCSF 进程活动
const classProcess = 1007

const batchLimit = 1000

// lateWindow 每轮从上一轮扫到的上界再往回看这么久：agent 断线攒批、队列重投的事件 ts 早于游标才入库，
// 只按 ts 往前推就永远跳过它们。回看重复处理的事件由基线表挡住（已知组合直接剔掉），不会重复告警。
// 晚到超过这个窗口的仍会漏看——events 没有入库序列可作游标，只能按 ts 有界回看
const lateWindow = 10 * time.Minute

type Engine struct {
	DB       *ent.Client
	Suppress *suppress.Store
	// SQL 核对可信自动化来源用；不配置时不认，照常告警
	SQL            automation.Querier
	LearningPeriod time.Duration
	Interval       time.Duration

	// cursor 上一轮完整扫完的上界（事件 ts），只在整轮副作用全部成功后推进
	cursor time.Time
}

// pos 批内翻页的 (ts, id) 复合游标：同一 ts 的事件跨批也不会被跳过
type pos struct {
	ts time.Time
	id uuid.UUID
}

func (e *Engine) Run(ctx context.Context) {
	// 断点从基线表恢复：晚于最后一条基线的事件还没看过。
	// 空表说明是首次启用，从现在开始学，不回放历史。
	last, err := e.DB.ProcessBaseline.Query().
		Order(ent.Desc(processbaseline.FieldFirstSeen)).
		First(ctx)
	if err == nil {
		e.cursor = last.FirstSeen
	} else {
		e.cursor = time.Now()
	}

	ticker := time.NewTicker(e.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := e.round(ctx, time.Now()); err != nil {
				slog.Error("UEBA 批次失败", "err", err)
			}
		}
	}
}

// round 从 cursor−lateWindow 起按 (ts, id) 翻页读到 upTo。任何一批失败都不推进游标，
// 下一轮从同一起点重读——已成功批次写下的基线让重读幂等
func (e *Engine) round(ctx context.Context, upTo time.Time) error {
	from := pos{ts: e.cursor.Add(-lateWindow)}
	for {
		next, n, err := e.batch(ctx, from, upTo)
		if err != nil {
			return err
		}
		if n < batchLimit {
			break
		}
		from = next
	}
	e.cursor = upTo
	return nil
}

type comboKey struct {
	asset uuid.UUID
	exe   string
}

// batch 处理 (ts, id) > from 且 ts ≤ upTo 的一批事件，返回下一页起点与读到的条数。
// 基线与告警同一事务提交：只落基线不落告警，重读时组合已知，告警就永久丢了
func (e *Engine) batch(ctx context.Context, from pos, upTo time.Time) (pos, int, error) {
	events, err := e.DB.Event.Query().
		Where(
			event.ClassUIDEQ(classProcess),
			event.AssetIDNotNil(),
			event.TsGTE(from.ts),
			event.Or(event.TsGT(from.ts), event.IDGT(from.id)),
			event.TsLTE(upTo),
		).
		Order(ent.Asc(event.FieldTs), ent.Asc(event.FieldID)).
		Limit(batchLimit).
		All(ctx)
	if err != nil || len(events) == 0 {
		return from, 0, err
	}
	last := events[len(events)-1]
	next := pos{ts: last.Ts, id: last.ID}

	// 批内去重，同一组合保留最早那条事件。平台指令拉起的进程不进基线也不报：
	// AI 或人下发的指令跑过一个新程序，不该让以后别人再跑它时变成「见过的」
	fresh := map[comboKey]*ent.Event{}
	for _, ev := range events {
		exe := exePath(ev.Raw)
		if exe == "" {
			continue
		}
		if ok, err := e.commanded(ctx, ev); err != nil {
			return from, 0, err
		} else if ok {
			continue
		}
		k := comboKey{*ev.AssetID, exe}
		if _, seen := fresh[k]; !seen {
			fresh[k] = ev
		}
	}
	if len(fresh) == 0 {
		return next, len(events), nil
	}

	// 已知组合从候选里剔掉，剩下的才是首次出现
	paths := make([]string, 0, len(fresh))
	assets := map[uuid.UUID]bool{}
	for k := range fresh {
		// 旧版基线可能存着合并前的写法，一并查出来
		paths = append(paths, BaselinePaths(k.exe)...)
		assets[k.asset] = true
	}
	known, err := e.DB.ProcessBaseline.Query().
		Where(processbaseline.ExePathIn(paths...)).
		All(ctx)
	if err != nil {
		return from, 0, err
	}
	for _, b := range known {
		delete(fresh, comboKey{b.AssetID, canonicalPath(b.ExePath)})
	}
	if len(fresh) == 0 {
		return next, len(events), nil
	}

	// 学习期：资产在基线里最早的记录距事件不足学习期就只学不报
	assetIDs := make([]uuid.UUID, 0, len(assets))
	for id := range assets {
		assetIDs = append(assetIDs, id)
	}
	var mins []struct {
		AssetID uuid.UUID `json:"asset_id"`
		Min     time.Time `json:"min"`
	}
	if err := e.DB.ProcessBaseline.Query().
		Where(processbaseline.AssetIDIn(assetIDs...)).
		GroupBy(processbaseline.FieldAssetID).
		Aggregate(ent.Min(processbaseline.FieldFirstSeen)).
		Scan(ctx, &mins); err != nil {
		return from, 0, err
	}
	learnedSince := map[uuid.UUID]time.Time{}
	for _, m := range mins {
		learnedSince[m.AssetID] = m.Min
	}

	baselines := make([]*ent.ProcessBaselineCreate, 0, len(fresh))
	var alerts []*ent.AlertCreate
	for k, ev := range fresh {
		baselines = append(baselines, e.DB.ProcessBaseline.Create().
			SetAssetID(k.asset).
			SetExePath(k.exe).
			SetFirstSeen(ev.Ts))

		since, learning := learnedSince[k.asset]
		if !learning || ev.Ts.Sub(since) < e.LearningPeriod {
			continue
		}
		var raw map[string]any
		_ = json.Unmarshal(ev.Raw, &raw)
		if raw == nil {
			raw = map[string]any{}
		}
		if ev.Username != nil {
			sigma.WithActor(raw, *ev.Username)
		}
		var lineage []map[string]any
		if e.Suppress != nil && e.Suppress.NeedsLineage() {
			lineage = suppress.ResolveLineageEnt(ctx, e.DB, &k.asset, ev.ParentProcessGUID, ev.Ts, raw)
		}
		if e.Suppress.SuppressedWithLineage(sigma.RuleNewProcess, &k.asset, raw, lineage, ev.Ts) {
			continue
		}
		// 可信自动化来源的会话、容器健康检查里跑出的新程序照常学进基线，告警挂到来源上、不进关联
		var source *uuid.UUID
		if e.SQL != nil && ev.Source == "agent" {
			var err error
			if source, err = automation.Of(ctx, e.SQL, raw, &k.asset, ev.Ts); err != nil {
				return from, 0, err
			}
		}
		alerts = append(alerts, e.DB.Alert.Create().
			SetNillableAutomationID(source).
			SetHealthcheck(ev.Source == "agent" && automation.Healthcheck(raw)).
			SetTs(ev.Ts).
			SetRuleID(sigma.RuleNewProcess).
			SetSeverity(2).
			SetEventID(ev.ID).
			SetAssetID(k.asset).
			SetLastTs(ev.Ts))
	}

	// 单写者且 known 差集已剔重，直接插入不会撞唯一索引
	tx, err := e.DB.Tx(ctx)
	if err != nil {
		return from, 0, err
	}
	if _, err := tx.ProcessBaseline.CreateBulk(baselines...).Save(ctx); err != nil {
		_ = tx.Rollback()
		return from, 0, err
	}
	if len(alerts) > 0 {
		if _, err := tx.Alert.CreateBulk(alerts...).Save(ctx); err != nil {
			_ = tx.Rollback()
			return from, 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return from, 0, err
	}
	if len(alerts) > 0 {
		slog.Info("UEBA 首次出现告警", "count", len(alerts))
	}
	return next, len(events), nil
}

// commanded 进程是否由经数据库核验的平台指令在有效期内拉起（不盲信事件体自报标记）
func (e *Engine) commanded(ctx context.Context, ev *ent.Event) (bool, error) {
	q, ok := e.SQL.(cmdorigin.Querier)
	if !ok || ev.AssetID == nil {
		return false, nil
	}
	var doc map[string]any
	if json.Unmarshal(ev.Raw, &doc) != nil {
		return false, nil
	}
	id, err := cmdorigin.Of(ctx, q, doc, ev.AssetID, ev.Ts)
	return id != nil, err
}

// exePath 从进程事件里取可执行文件路径，取不到返回空。
func exePath(raw json.RawMessage) string {
	var doc struct {
		Process struct {
			File struct {
				Path string `json:"path"`
			} `json:"file"`
		} `json:"process"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return ""
	}
	return canonicalPath(doc.Process.File.Path)
}

// usrMerged 是 merged-usr 下指向 /usr 的顶层目录。
var usrMerged = []string{"/bin/", "/sbin/", "/lib/", "/lib64/"}

// canonicalPath 把 /bin/rm 归到 /usr/bin/rm。主流发行版早已 merged-usr，
// 两种写法是同一个文件，按原样记基线会让同一进程"首次出现"两次。
// 代价是非 merged-usr 的老系统上两者不再区分——那只影响首次出现，不影响规则匹配。
func canonicalPath(p string) string {
	for _, d := range usrMerged {
		if strings.HasPrefix(p, d) {
			return "/usr" + p
		}
	}
	return tempDirs(p)
}

// scratch 临时目录：构建与测试每次在这里新建随机命名的目录（go-build123/b001、TestFoo456/001、pytest-150）
var scratch = []string{"/tmp/", "/var/tmp/"}

// randomPart 目录名里的随机部分：长数字串与独立成段的长十六进制串（go-build 的 d 不算进去）
var randomPart = regexp.MustCompile(`\b[0-9a-f]{8,}\b|[0-9]{3,}`)

// tempDirs 把临时目录下各级目录名里的随机部分归成 N，文件名不动：同一个程序换个随机目录重跑不算首次出现，
// 换了名字的程序照样算。CI 主机的 go test 每天因此多出两千条「首次出现」
func tempDirs(p string) string {
	i := strings.LastIndexByte(p, '/')
	for _, d := range scratch {
		if strings.HasPrefix(p, d) && i >= len(d) {
			return d + randomPart.ReplaceAllString(p[len(d):i], "N") + p[i:]
		}
	}
	return p
}

// legacyPath 是 canonicalPath 的逆：/usr/bin/rm → /bin/rm，其余原样返回。
func legacyPath(p string) string {
	if q := strings.TrimPrefix(p, "/usr"); q != p && canonicalPath(q) == p {
		return q
	}
	return p
}

// BaselinePaths 返回与检测引擎一致的规范路径及旧版基线路径，供只读查证复用。
func BaselinePaths(path string) []string {
	canonical := canonicalPath(path)
	return []string{canonical, legacyPath(canonical)}
}
