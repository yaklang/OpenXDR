package janitor

import (
	"context"
	"io/fs"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/aisessionbinding"
	"openxdr/server/ent/incident"
	"openxdr/server/ent/predicate"
	"openxdr/server/ent/question"
)

const (
	defaultAISessionMaxBytes int64 = 2 * 1024 * 1024 * 1024 // 2 GiB
	aiSessionPruneBatch            = 200
)

// sweepAISessions 清理本节点已过期的 Solaris 归档会话，并在超过磁盘软上限时按最旧已结案 LRU 回收。
// 豁免规则：未结案安全事件（status ∈ open/triaged）及仍存在未答总控问题的事件一律跳过，不中断研判与人工追问。
func (j *Janitor) sweepAISessions(ctx context.Context, now time.Time) (int, error) {
	if j == nil || j.DB == nil || j.AIRuntime == nil {
		return 0, nil
	}
	nodeID := j.AIRuntime.Accessor().NodeID()
	pruned := 0
	openQuestionIncidents, _ := j.loadOpenQuestionIncidents(ctx)

	// 1. 按 TTL 清理已到期的本节点归档会话
	err := j.eachArchived(ctx, now, nodeID, openQuestionIncidents, []predicate.AISessionBinding{aisessionbinding.ExpiresAtLT(now)},
		func(b *ent.AISessionBinding) bool {
			if j.pruneOneBinding(ctx, b) {
				pruned++
			}
			return true
		})
	if err != nil {
		return pruned, err
	}

	// 2. 磁盘软上限 LRU 回收（按最旧已归档会话依次清理，同样豁免未结案/待答问题事件）
	maxBytes := j.SessionMaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultAISessionMaxBytes
	}
	dataDir := j.AIRuntime.DataDir()
	if dataDir == "" {
		return pruned, nil
	}
	used := dirSizeBytes(dataDir)
	if used <= maxBytes {
		return pruned, nil
	}
	err = j.eachArchived(ctx, now, nodeID, openQuestionIncidents, nil, func(b *ent.AISessionBinding) bool {
		var sz int64
		if isSafeSessionID(b.SolarisSessionID) {
			sz = dirSizeBytes(filepath.Join(dataDir, "sessions", b.SolarisSessionID))
		}
		if j.pruneOneBinding(ctx, b) {
			pruned++
			used = max(0, used-sz)
		}
		return used > maxBytes
	})
	return pruned, err
}

// eachArchived 按 updated_at、id 从旧到新分页遍历本节点未豁免的归档绑定，fn 返回 false 即停。
// 要翻页而不是只看最旧一批：最旧的一批若全被豁免（事件未结案、有待答问题），只看一批就永远轮不到后面的。
// 只看本轮开始（now）之前更新的：删除失败退回 archived 会刷新 updated_at，不设上界会被游标再次翻到、反复重试
func (j *Janitor) eachArchived(ctx context.Context, now time.Time, nodeID string, openQuestionIncidents map[uuid.UUID]struct{},
	where []predicate.AISessionBinding, fn func(*ent.AISessionBinding) bool) error {
	var last *ent.AISessionBinding
	for {
		q := j.DB.AISessionBinding.Query().
			Where(
				aisessionbinding.StatusEQ(aisessionbinding.StatusArchived),
				aisessionbinding.Or(aisessionbinding.NodeIDEQ(nodeID), aisessionbinding.NodeIDEQ("")),
				aisessionbinding.UpdatedAtLTE(now),
			).
			Where(where...)
		if last != nil {
			q = q.Where(aisessionbinding.Or(
				aisessionbinding.UpdatedAtGT(last.UpdatedAt),
				aisessionbinding.And(aisessionbinding.UpdatedAtEQ(last.UpdatedAt), aisessionbinding.IDGT(last.ID)),
			))
		}
		page, err := q.Order(ent.Asc(aisessionbinding.FieldUpdatedAt), ent.Asc(aisessionbinding.FieldID)).
			Limit(aiSessionPruneBatch).
			All(ctx)
		if err != nil {
			return err
		}
		exempt := j.exemptIncidents(ctx, page, openQuestionIncidents)
		for _, b := range page {
			if b.EntityKind == "incident" && exempt(b.EntityID) {
				continue
			}
			if !fn(b) {
				return nil
			}
		}
		if len(page) < aiSessionPruneBatch {
			return nil
		}
		last = page[len(page)-1]
	}
}

func (j *Janitor) loadOpenQuestionIncidents(ctx context.Context) (map[uuid.UUID]struct{}, bool) {
	openQs, err := j.DB.Question.Query().
		Where(question.StatusEQ("open")).
		Select(question.FieldIncidentIds).
		All(ctx)
	if err != nil {
		return nil, false
	}
	set := make(map[uuid.UUID]struct{}, len(openQs))
	for _, q := range openQs {
		for _, id := range q.IncidentIds {
			set[id] = struct{}{}
		}
	}
	return set, true
}

func isSafeSessionID(sid string) bool {
	return sid != "" && !strings.ContainsAny(sid, `/\`) && !strings.Contains(sid, "..")
}

// exemptIncidents 一页绑定里哪些事件的会话不能回收：未结案或被待答问题引用。整页一次查库；
// 查询失败（含未决问题没查出来）一律保守豁免，避免误删
func (j *Janitor) exemptIncidents(ctx context.Context, page []*ent.AISessionBinding, openQuestionIncidents map[uuid.UUID]struct{}) func(uuid.UUID) bool {
	var ids []uuid.UUID
	for _, b := range page {
		if b.EntityKind == "incident" && b.EntityID != uuid.Nil {
			ids = append(ids, b.EntityID)
		}
	}
	if len(ids) == 0 {
		return func(uuid.UUID) bool { return false }
	}
	open, err := j.DB.Incident.Query().
		Where(incident.IDIn(ids...), incident.StatusIn("open", "triaged")).
		IDs(ctx)
	if err != nil || openQuestionIncidents == nil {
		return func(id uuid.UUID) bool { return id != uuid.Nil }
	}
	return func(id uuid.UUID) bool {
		_, asked := openQuestionIncidents[id]
		return asked || slices.Contains(open, id)
	}
}

// RunLocalAISessionSweeper 每节点独立运行：定时按 TTL 与磁盘软上限回收本机过期的 Solaris 归档会话。
func (j *Janitor) RunLocalAISessionSweeper(ctx context.Context) {
	if j == nil || j.AIRuntime == nil || j.DB == nil {
		return
	}
	interval := j.Interval
	if interval <= 0 {
		interval = time.Hour
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if n, err := j.sweepAISessions(ctx, time.Now().UTC()); err != nil {
				slog.Error("清理本节点过期 AI 归档会话失败", "err", err)
			} else if n > 0 {
				slog.Info("清理本节点过期 AI 归档会话", "pruned", n)
			}
		}
	}
}

// pruneOneBinding 先按查出时的 updated_at 把绑定抢占成 pruned，再删目录：查出名单之后会话又被打开或续用（绑定被改写）的，
// 抢占落空就跳过，不会把正在用的会话目录删掉。删除失败退回 archived，留待下一轮。
func (j *Janitor) pruneOneBinding(ctx context.Context, b *ent.AISessionBinding) bool {
	now := time.Now().UTC().Truncate(time.Microsecond) // 与库里的精度一致，退回时才能按它比对
	n, err := j.DB.AISessionBinding.Update().
		Where(
			aisessionbinding.IDEQ(b.ID),
			aisessionbinding.StatusEQ(aisessionbinding.StatusArchived),
			aisessionbinding.UpdatedAtEQ(b.UpdatedAt),
		).
		SetStatus(aisessionbinding.StatusPruned).
		SetUpdatedAt(now).
		Save(ctx)
	if err != nil {
		slog.Warn("标记 AI 会话绑定为 pruned 失败", "id", b.ID, "err", err)
		return false
	}
	if n == 0 {
		return false
	}
	if err := j.AIRuntime.Accessor().DeleteSession(ctx, b.SolarisSessionID); err != nil {
		lower := strings.ToLower(err.Error())
		if !strings.Contains(lower, "not-found") && !strings.Contains(lower, "not found") && !strings.Contains(lower, "no such file") {
			slog.Warn("删除本地 Solaris 会话目录失败，本轮保留绑定待下次重试", "session", b.SolarisSessionID, "err", err)
			if rErr := j.DB.AISessionBinding.Update().
				Where(
					aisessionbinding.IDEQ(b.ID),
					aisessionbinding.StatusEQ(aisessionbinding.StatusPruned),
					aisessionbinding.UpdatedAtEQ(now),
				).
				SetStatus(aisessionbinding.StatusArchived).
				Exec(ctx); rErr != nil {
				slog.Warn("退回 AI 会话绑定为 archived 失败", "id", b.ID, "err", rErr)
			}
			return false
		}
	}
	return true
}

func dirSizeBytes(root string) int64 {
	var total int64
	_ = filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if info, iErr := d.Info(); iErr == nil {
			total += info.Size()
		}
		return nil
	})
	return total
}
