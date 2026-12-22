package findings

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"time"

	"entgo.io/ent/dialect/sql"
	"github.com/google/uuid"
	"openxdr/server/ent"
	"openxdr/server/ent/asset"
	"openxdr/server/ent/finding"
	"openxdr/server/internal/audit"
)

// EarlierWake 只缩短复查时间，不解除租约、冷却或授予执行权。
// 等人或等外部依赖阻塞期间忽略模型自填的 WakeAt，避免把服务端 BlockedDelay 退避提前。
func EarlierWake(w *Work, now, next time.Time) time.Time {
	candidates := []*time.Time{w.RetryAt}
	if !WaitingBlocker(w.Blocker) {
		candidates = append(candidates, w.WakeAt)
	}
	for _, at := range candidates {
		if at != nil && at.After(now) && at.Before(next) {
			next = *at
		}
	}
	return next
}

// DependencyStatus 显式区分三种上游依赖形态，避免把「无结构化依赖」与「存在未恢复上游」混为一谈。
type DependencyStatus int

const (
	// DepUnstructured 未登记结构化 depends_on（无依赖或纯人工文字描述的外部依赖）。
	DepUnstructured DependencyStatus = iota
	// DepPending 存在结构化 depends_on，且至少一条上游待办尚未 resolved。
	DepPending
	// DepResolved 存在结构化 depends_on，且全部上游待办已确认为 resolved。
	DepResolved
	// DepMissing 没有仍在本组、尚未恢复的上游，但有上游已删除或资产已移出本组，恢复与否无法再核实。
	// 与 DepPending 一样按未恢复处理，区别只在于失效的边可以由调用方显式去掉。
	DepMissing
)

// DependencyEval 一次依赖求值的不可变结果（状态 + 规范化指纹 + 已失效的上游）。
type DependencyEval struct {
	Status      DependencyStatus
	Fingerprint string
	Missing     []uuid.UUID
}

// Unrecovered 结构化依赖尚不能当作已恢复：仍有未恢复的上游，或有上游已无法核实。
func (e DependencyEval) Unrecovered() bool {
	return e.Status == DepPending || e.Status == DepMissing
}

// EvaluateDependencies 仅接受同组实际资产上的待办；resolved 必须由既有独立复核或人工流程产生。
// 上游已删除、不在本组或资产已移出本组的记入 Missing（不报错、不区分原因，不泄漏别组的存在性），
// 绝不把失去证据当成恢复。
func EvaluateDependencies(ctx context.Context, db *ent.Client, group, self uuid.UUID, ids []uuid.UUID) (DependencyEval, error) {
	if len(ids) > 5 {
		return DependencyEval{}, errors.New("最多五条依赖待办")
	}
	if len(ids) == 0 {
		return DependencyEval{Status: DepUnstructured}, nil
	}
	seen := make(map[uuid.UUID]bool, len(ids))
	for _, id := range ids {
		if id == uuid.Nil || id == self || seen[id] {
			return DependencyEval{}, errors.New("依赖待办不能重复或引用自己")
		}
		seen[id] = true
	}
	// 在同一个数据库快照里核对全部上游的状态和资产归属。
	rows, err := db.Finding.Query().Where(finding.IDIn(ids...), finding.GroupIDEQ(group)).
		Where(func(s *sql.Selector) {
			a := sql.Table(asset.Table)
			s.Join(a).On(s.C(finding.FieldAssetID), a.C(asset.FieldID)).
				Where(sql.EQ(a.C(asset.FieldGroupID), group))
		}).Select(finding.FieldID, finding.FieldStatus).All(ctx)
	if err != nil {
		return DependencyEval{}, err
	}
	values := make([]string, 0, len(ids))
	pending := false
	for _, row := range rows {
		delete(seen, row.ID)
		pending = pending || row.Status != "resolved"
		values = append(values, row.ID.String()+":"+row.Status)
	}
	var missing []uuid.UUID
	for _, id := range ids {
		if seen[id] {
			missing = append(missing, id)
			values = append(values, id.String()+":missing")
		}
	}
	sort.Strings(values)
	raw, _ := json.Marshal(values)
	sum := sha256.Sum256(raw)
	status := DepResolved
	switch {
	case pending:
		status = DepPending
	case len(missing) > 0:
		status = DepMissing
	}
	return DependencyEval{
		Status:      status,
		Fingerprint: hex.EncodeToString(sum[:]),
		Missing:     missing,
	}, nil
}

// DependencyState 保留既有三返回值签名，内部委托给 EvaluateDependencies。
func DependencyState(ctx context.Context, db *ent.Client, group, self uuid.UUID, ids []uuid.UUID) (string, bool, error) {
	eval, err := EvaluateDependencies(ctx, db, group, self, ids)
	if err != nil {
		return "", false, err
	}
	return eval.Fingerprint, eval.Status == DepResolved, nil
}

// LockFindingsInOrder 按 UUID 升序对给定待办加 FOR UPDATE 行锁（持锁至事务结束）。
// 一次锁多条待办的路径——计划写入的目标与直接上游、批量改状态、租约释放、总控作答 requeue、
// 资产转组时清理依赖边——都按 id 升序加锁，彼此不会交叉死锁；计划写入改 depends_on 时先拿组锁再进这里。
// 只改单行的 CAS 更新（不涉及依赖的计划写入、领取时 SKIP LOCKED）只持一把行锁，不参与排序。
func LockFindingsInOrder(ctx context.Context, tx *ent.Tx, group uuid.UUID, ids []uuid.UUID) (map[uuid.UUID]*ent.Finding, error) {
	unique := make([]uuid.UUID, 0, len(ids))
	seen := make(map[uuid.UUID]bool, len(ids))
	for _, id := range ids {
		if id == uuid.Nil || seen[id] {
			continue
		}
		seen[id] = true
		unique = append(unique, id)
	}
	if len(unique) == 0 {
		return map[uuid.UUID]*ent.Finding{}, nil
	}
	slices.SortFunc(unique, func(a, b uuid.UUID) int {
		return bytes.Compare(a[:], b[:])
	})
	rows, err := tx.Finding.Query().
		Where(finding.IDIn(unique...), finding.GroupIDEQ(group)).
		Order(ent.Asc(finding.FieldID)).
		Where(func(s *sql.Selector) { s.ForUpdate() }).
		All(ctx)
	if err != nil {
		return nil, err
	}
	locked := make(map[uuid.UUID]*ent.Finding, len(rows))
	for _, row := range rows {
		locked[row.ID] = row
	}
	return locked, nil
}

// ValidateDependencies 检查有界依赖图，拒绝环、越组与无法完整核实的长链。
func ValidateDependencies(ctx context.Context, db *ent.Client, group, self uuid.UUID, ids []uuid.UUID) error {
	eval, err := EvaluateDependencies(ctx, db, group, self, ids)
	if err != nil {
		return err
	}
	if len(eval.Missing) > 0 {
		return errors.New("依赖待办不存在或已不属于本组")
	}
	path := map[uuid.UUID]bool{self: true}
	count := 0
	var walk func([]uuid.UUID, int) error
	walk = func(next []uuid.UUID, depth int) error {
		if depth > 8 {
			return errors.New("依赖链过深，无法安全登记")
		}
		for _, id := range next {
			if path[id] {
				return errors.New("依赖待办形成循环")
			}
			count++
			if count > 64 {
				return errors.New("依赖图过大，无法安全登记")
			}
			row, err := db.Finding.Query().Where(finding.IDEQ(id), finding.GroupIDEQ(group)).Only(ctx)
			if ent.IsNotFound(err) {
				// 上游的上游已删除：不存在的节点接不回自己，成不了环，跳过即可。
				continue
			}
			if err != nil {
				return err
			}
			owned, err := db.Asset.Query().Where(asset.IDEQ(row.AssetID), asset.GroupIDEQ(group)).Exist(ctx)
			if err != nil || !owned {
				return errors.New("依赖链资产已不属于本组")
			}
			var w Work
			if len(row.Work) > 0 {
				if err := json.Unmarshal(row.Work, &w); err != nil {
					return err
				}
			}
			path[id] = true
			if err := walk(w.DependsOn, depth+1); err != nil {
				return err
			}
			delete(path, id)
		}
		return nil
	}
	return walk(ids, 0)
}

// RefreshWake 在正常调度领取前核对条件；只安排重新调查，不自动结案或提升人工权限。
func RefreshWake(ctx context.Context, db *ent.Client, group uuid.UUID, now time.Time, inspect func(context.Context, *ent.Finding) (RepairCapabilities, error)) error {
	rows, err := db.Finding.Query().Where(finding.GroupIDEQ(group), finding.StatusEQ("open"), finding.Or(finding.WorkLeaseUntilIsNil(), finding.WorkLeaseUntilLTE(now))).All(ctx)
	if err != nil {
		return err
	}
	for _, f := range rows {
		owned, err := db.Asset.Query().
			Where(asset.IDEQ(f.AssetID), asset.GroupIDEQ(group), asset.RetiredAtIsNil(), asset.ParkedAtIsNil()).
			Exist(ctx)
		if err != nil {
			return err
		}
		if !owned {
			continue
		}
		var w Work
		if len(f.Work) > 0 {
			if err := json.Unmarshal(f.Work, &w); err != nil {
				return err
			}
		}
		if f.WorkOwner != "ai" && !(f.WorkOwner == "human" && w.Stage == "blocked") {
			continue
		}
		before := EncodeWork(w)
		reason := ""
		if w.Version < 3 && MachineBlocker(w.Blocker) {
			reason = "capability_upgrade"
		}
		if inspect != nil {
			cap, err := inspect(ctx, f)
			if err != nil {
				return err
			}
			if w.PolicyFingerprint != "" && cap.PolicyFingerprint != w.PolicyFingerprint {
				reason = "authorization_changed"
			}
			w.PolicyFingerprint = cap.PolicyFingerprint
			if w.Blocker == "maintenance_window_required" && w.RetryAt == nil && cap.RetryAt != nil {
				w.RetryAt = cap.RetryAt
			}
		}
		if w.RetryAt != nil && !w.RetryAt.After(now) {
			reason = "cooldown_or_window_elapsed"
			w.RetryAt = nil
		}
		if w.WakeAt != nil && !w.WakeAt.After(now) {
			if !WaitingBlocker(w.Blocker) {
				reason = "scheduled_review"
			}
			w.WakeAt = nil
		}
		if len(w.DependsOn) > 0 {
			dep, err := EvaluateDependencies(ctx, db, group, f.ID, w.DependsOn)
			if err != nil {
				continue
			}
			// 上游已删除或转组时保持阻塞，不把失去证据当成恢复；只唤醒一次，让跟进去掉失效的依赖边。
			if dep.Fingerprint != w.DependencyFingerprint {
				switch {
				case dep.Status == DepResolved:
					reason = "dependency_recovered"
				case len(dep.Missing) > 0:
					reason = "dependency_unverifiable"
				}
			}
			w.DependencyFingerprint = dep.Fingerprint
		}
		w.Version = 3
		if reason != "" {
			w.LastWakeReason = reason
		}
		encoded := EncodeWork(w)
		if string(encoded) == string(before) && reason == "" {
			continue
		}
		tx, err := db.Tx(ctx)
		if err != nil {
			return err
		}
		update := tx.Finding.Update().Where(finding.IDEQ(f.ID), finding.GroupIDEQ(group), finding.StatusEQ("open"), Snapshot(f), finding.Or(finding.WorkLeaseUntilIsNil(), finding.WorkLeaseUntilLTE(now))).SetWork(encoded)
		if reason != "" {
			update.SetWorkNextCheckAt(now)
		}
		n, err := update.Save(ctx)
		if err == nil && n == 1 && reason != "" {
			err = audit.Checked(ctx, tx.AuditLog.Create(), "system", "server", "finding_work_woken", f.ID.String(), "reason="+reason)
		}
		if err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// DeleteForAsset 资产换组或移出组时删掉它的全部待办，并在同一事务里摘掉别的待办指向它们的依赖边。
// 被删的上游恢复与否再也无法核实：等这条上游的 external_dependency 待办整组摘掉结构化依赖、保留阻塞，
// 只能由人解除，不会因剩下的上游恢复而被模型解开；其余待办只摘失效的边。受影响的待办立即唤醒重新评估。
// 加锁顺序与其他多行路径一致：被删待办和受影响待办合在一起按 id 升序加锁。
func DeleteForAsset(ctx context.Context, tx *ent.Tx, assetID uuid.UUID, now time.Time) error {
	doomed, err := tx.Finding.Query().Where(finding.AssetIDEQ(assetID)).Select(finding.FieldID, finding.FieldGroupID).All(ctx)
	if err != nil || len(doomed) == 0 {
		return err
	}
	gone := make(map[uuid.UUID]bool, len(doomed))
	groups := make([]uuid.UUID, 0, 1)
	for _, f := range doomed {
		gone[f.ID] = true
		if !slices.Contains(groups, f.GroupID) {
			groups = append(groups, f.GroupID)
		}
	}
	dependents, err := tx.Finding.Query().Where(finding.GroupIDIn(groups...), finding.AssetIDNEQ(assetID)).
		Where(func(s *sql.Selector) { s.Where(sql.NotNull(s.C(finding.FieldWork) + "->'depends_on'")) }).
		IDs(ctx)
	if err != nil {
		return err
	}
	ids := dependents
	for id := range gone {
		ids = append(ids, id)
	}
	locked, err := tx.Finding.Query().Where(finding.IDIn(ids...)).Order(ent.Asc(finding.FieldID)).
		Where(func(s *sql.Selector) { s.ForUpdate() }).All(ctx)
	if err != nil {
		return err
	}
	for _, f := range locked {
		if f.AssetID == assetID || len(f.Work) == 0 {
			continue
		}
		var w Work
		if err := json.Unmarshal(f.Work, &w); err != nil {
			return err
		}
		kept := slices.DeleteFunc(slices.Clone(w.DependsOn), func(id uuid.UUID) bool { return gone[id] })
		if len(kept) == len(w.DependsOn) {
			continue
		}
		if w.Blocker == "external_dependency" {
			kept = nil
			w.BlockerDetail = "登记的上游待办已随资产移出本组删除，恢复与否无法再核实，需人工确认"
		}
		w.DependsOn, w.DependencyFingerprint = kept, ""
		w.LastWakeReason = "dependency_removed"
		if err := tx.Finding.UpdateOneID(f.ID).SetWork(EncodeWork(w)).SetWorkNextCheckAt(now).Exec(ctx); err != nil {
			return err
		}
		if err := audit.Checked(ctx, tx.AuditLog.Create(), "system", "server", "finding_dependency_removed", f.ID.String(),
			"上游待办随资产 "+assetID.String()+" 移出本组被删除，已摘掉失效的依赖边，阻塞="+w.Blocker); err != nil {
			return err
		}
	}
	_, err = tx.Finding.Delete().Where(finding.AssetIDEQ(assetID)).Exec(ctx)
	return err
}
