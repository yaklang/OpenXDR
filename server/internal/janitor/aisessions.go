package janitor

import (
	"context"
	"io/fs"
	"log/slog"
	"path/filepath"
	"slices"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/aisessionbinding"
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

	// 1. 按 TTL 清理已到期的本节点归档会话
	expired, err := j.DB.AISessionBinding.Query().
		Where(
			aisessionbinding.StatusEQ(aisessionbinding.StatusArchived),
			aisessionbinding.ExpiresAtLT(now),
			aisessionbinding.Or(aisessionbinding.NodeIDEQ(nodeID), aisessionbinding.NodeIDEQ("")),
		).
		Order(ent.Asc(aisessionbinding.FieldUpdatedAt)).
		Limit(aiSessionPruneBatch).
		All(ctx)
	if err != nil {
		return 0, err
	}
	for _, b := range expired {
		if j.shouldExemptBinding(ctx, b) {
			continue
		}
		if j.pruneOneBinding(ctx, b) {
			pruned++
		}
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

	candidates, err := j.DB.AISessionBinding.Query().
		Where(
			aisessionbinding.StatusEQ(aisessionbinding.StatusArchived),
			aisessionbinding.Or(aisessionbinding.NodeIDEQ(nodeID), aisessionbinding.NodeIDEQ("")),
		).
		Order(ent.Asc(aisessionbinding.FieldUpdatedAt)).
		Limit(aiSessionPruneBatch).
		All(ctx)
	if err != nil {
		return pruned, err
	}
	for _, b := range candidates {
		if used <= maxBytes {
			break
		}
		if j.shouldExemptBinding(ctx, b) {
			continue
		}
		sessDir := filepath.Join(dataDir, "sessions", b.SolarisSessionID)
		sz := dirSizeBytes(sessDir)
		if j.pruneOneBinding(ctx, b) {
			pruned++
			used = max(0, used-sz)
		}
	}
	return pruned, nil
}

func (j *Janitor) shouldExemptBinding(ctx context.Context, b *ent.AISessionBinding) bool {
	if b.EntityKind != "incident" || b.EntityID == uuid.Nil {
		return false
	}
	inc, err := j.DB.Incident.Get(ctx, b.EntityID)
	if ent.IsNotFound(err) {
		return false
	}
	if err != nil {
		return true // 查询失败保守豁免，避免误删
	}
	if inc.Status == "open" || inc.Status == "triaged" {
		return true
	}
	// 有未答总控问题引用该事件时豁免（按 IncidentIDs 精确核对）
	openQs, qErr := j.DB.Question.Query().
		Where(question.StatusEQ("open")).
		Select(question.FieldIncidentIds).
		All(ctx)
	if qErr != nil {
		return true
	}
	for _, q := range openQs {
		if slices.Contains(q.IncidentIds, b.EntityID) {
			return true
		}
	}
	return false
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

func (j *Janitor) pruneOneBinding(ctx context.Context, b *ent.AISessionBinding) bool {
	if err := j.AIRuntime.Accessor().DeleteSession(ctx, b.SolarisSessionID); err != nil {
		slog.Debug("删除本地 Solaris 会话目录返回非空错误（可能已不存在）", "session", b.SolarisSessionID, "err", err)
	}
	if err := j.DB.AISessionBinding.UpdateOneID(b.ID).
		SetStatus(aisessionbinding.StatusPruned).
		SetUpdatedAt(time.Now().UTC()).
		Exec(ctx); err != nil {
		slog.Warn("标记 AI 会话绑定为 pruned 失败", "id", b.ID, "err", err)
		return false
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
