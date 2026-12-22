package notify

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/google/uuid"
	"openxdr/server/internal/clockskew"
)

// 每个自然日先按用途合计。会话走消息账，其他用途走平台账；推理已在输出内。
const aiDailyUsage = `
WITH calls AS (
 SELECT m.created_at AS ts,s.kind AS feature,
 greatest(coalesce((m.content->'usage'->>'input')::bigint,0)-coalesce((m.content->'usage'->>'cacheRead')::bigint,0),0)
 +coalesce((m.content->'usage'->>'output')::bigint,0) AS tokens
 FROM session_messages m JOIN agent_sessions s ON s.id=m.session_id
 WHERE m.role='assistant' AND m.id >= $4 AND m.created_at >= $1 AND m.created_at < $2
 UNION ALL
 SELECT ts,feature,greatest(input-cache_read,0)+output
 FROM ai_usages WHERE feature NOT IN ('chat','task') AND ts >= $1 AND ts < $2
)
SELECT ($2::timestamptz AT TIME ZONE $3)::date-(ts AT TIME ZONE $3)::date AS age,feature,sum(tokens)
FROM calls GROUP BY 1,2 ORDER BY 1,2`

func (a *AIAlerts) WatchUsage(ctx context.Context, zone *time.Location, thresholds func() (int, int)) {
	tick := time.NewTicker(30 * time.Minute)
	defer tick.Stop()
	for {
		multiple, floor := thresholds()
		if err := a.checkUsage(ctx, time.Now().In(zone), multiple, floor); err != nil && ctx.Err() == nil {
			slog.Error("检查 AI 用量突增失败", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

type dailyUsage struct {
	days    [7]int64
	top     int64
	feature string
}

func (a *AIAlerts) usage(ctx context.Context, from, until time.Time) (dailyUsage, error) {
	var usage dailyUsage
	// 消息主键是写入时生成的 UUIDv7。用前 48 位毫秒时间定位起点，仍按 created_at 划分自然日。
	var id uuid.UUID
	binary.BigEndian.PutUint64(id[:8], uint64(from.Add(-clockskew.Max).UnixMilli())<<16)
	rows, err := a.db.QueryContext(ctx, aiDailyUsage, from, until, from.Location().String(), id)
	if err != nil {
		return usage, err
	}
	defer rows.Close()
	for rows.Next() {
		var age int
		var f string
		var n int64
		if err := rows.Scan(&age, &f, &n); err != nil {
			return usage, err
		}
		if age < 1 || age > len(usage.days) {
			return usage, fmt.Errorf("AI 用量日期超出统计范围")
		}
		usage.days[age-1] += n
		if age == 1 && n > usage.top {
			usage.feature, usage.top = f, n
		}
	}
	return usage, rows.Err()
}

// 只在当天达到提醒下限后计算前七个完整自然日的中位数。切主或重启后沿用同一时区、同一天的值。
func (a *AIAlerts) baseline(ctx context.Context, today time.Time) (int64, error) {
	const key = "notify.ai.baseline"
	day := today.Location().String() + "/" + today.Format(time.DateOnly)
	var median int64
	err := a.db.QueryRowContext(ctx, `SELECT (value->>'median')::bigint FROM settings WHERE id=$1 AND value->>'day'=$2`, key, day).Scan(&median)
	if !errors.Is(err, sql.ErrNoRows) {
		return median, err
	}
	week, err := a.usage(ctx, today.AddDate(0, 0, -7), today)
	if err != nil {
		return 0, err
	}
	slices.Sort(week.days[:])
	median = week.days[3]
	_, err = a.db.ExecContext(ctx, `INSERT INTO settings(id,value,updated_at)
		VALUES($1,jsonb_build_object('day',$2::text,'median',$3::bigint),now())
		ON CONFLICT(id) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`, key, day, median)
	return median, err
}

func (a *AIAlerts) checkUsage(ctx context.Context, now time.Time, multiple, floor int) error {
	if multiple == 0 {
		return nil
	}
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	usage, err := a.usage(ctx, today, today.AddDate(0, 0, 1))
	if err != nil {
		return err
	}
	total := usage.days[0]
	if total < int64(floor) {
		return nil
	}
	median, err := a.baseline(ctx, today)
	if err != nil || total <= median*int64(multiple) {
		return err
	}
	day := now.Format(time.DateOnly)
	return a.change(ctx, true, func(s *aiState) {
		if s.Day >= day {
			return
		}
		s.Day = day
		name := map[string]string{
			"triage": "事件研判", "task": "定时任务", "chat": "AI 助手", "annotate": "资产标注", "explain": "日志解读",
			"enrichment": "深度增强", "enrichment_seed": "深度增强准备", "closure_review": "结案审计", "triage_adversarial": "研判复核",
			"review": "独立审计", "finding_review": "运维待办复核", "containment": "自主响应", "host_import": "主机导入",
			"probe": "只读追问", "fork_seed": "分支会话准备", "triage_eval": "研判评估",
		}[usage.feature]
		if name == "" {
			name = "其他平台调用"
		}
		body := fmt.Sprintf("%s 未命中输入与输出合计 %d token，近 7 天日中位数 %d。用量最高的用途为%s（%.1f%%）。仅提醒，不限制调用。", day, total, median, name, 100*float64(usage.top)/float64(total))
		s.Pending = append(s.Pending, aiNotice{ID: "ai-usage-" + day, Title: "AI 用量突增", Body: body, Path: "/settings?tab=usage", Until: today.AddDate(0, 0, 1).Unix()})
	})
}
