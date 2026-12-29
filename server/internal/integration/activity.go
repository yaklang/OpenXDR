package integration

import (
	"context"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"openxdr/server/ent"
)

// RecordActivity 每批只写一行，各节点原子累加。迟到的写入不能覆盖次日同一分钟的数据。
// 统计失败不改变事件接收、任务领取和回查的结果。
func RecordActivity(ctx context.Context, db *ent.Client, id uuid.UUID, capability string, n int) {
	if db == nil {
		return
	}
	now := time.Now().UTC()
	slot := (now.Unix() / 60) % 1440
	if capability == "intel" {
		slot = 0
	} // 情报只记最近一次拉取
	_, err := db.ExecContext(ctx, `INSERT INTO link_activities AS a (id,source_id,capability,slot,last_at,total)
 VALUES ($1,$2,$3,$4,$5,$6)
 ON CONFLICT (source_id,capability,slot) DO UPDATE SET
 last_at=greatest(a.last_at,excluded.last_at),
 total=CASE WHEN date_trunc('minute',a.last_at)=date_trunc('minute',excluded.last_at)
 THEN a.total+excluded.total ELSE excluded.total END
 WHERE date_trunc('minute',a.last_at)<=date_trunc('minute',excluded.last_at)`, uuid.New(), id, capability, slot, now, n)
	if err != nil {
		slog.Warn("对接次数未能保存", "source", id, "capability", capability)
	}
}
