// Package customrule 控制台维护的自定义 Sigma 规则：存 custom_rules 表，各节点周期读取，
// 内容变了就整体重编译并原子替换 sigma.Overlay 的自定义层。
package customrule

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"sync"
	"time"

	"entgo.io/ent/dialect/sql"

	"openxdr/server/ent"
	"openxdr/server/ent/customrule"
	"openxdr/server/ent/setting"
	"openxdr/server/internal/sigma"
)

// DisabledRulesSettingKey settings 表里存放被禁用内置规则 ID 列表的键名。
const DisabledRulesSettingKey = "disabled_rules"

// LoadDisabled 读出被禁用的内置规则 ID 列表（未配置时返回空切片）。
func LoadDisabled(ctx context.Context, db *ent.Client) ([]string, error) {
	row, err := db.Setting.Get(ctx, DisabledRulesSettingKey)
	if ent.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var ids []string
	if err := json.Unmarshal(row.Value, &ids); err != nil {
		return nil, err
	}
	return ids, nil
}

// SaveDisabled 持久化被禁用的内置规则 ID 列表（去重排序）。
func SaveDisabled(ctx context.Context, db *ent.Client, ids []string) error {
	seen := make(map[string]bool, len(ids))
	clean := make([]string, 0, len(ids))
	for _, id := range ids {
		if id != "" && !seen[id] {
			seen[id] = true
			clean = append(clean, id)
		}
	}
	sort.Strings(clean)
	raw, err := json.Marshal(clean)
	if err != nil {
		return err
	}
	n, err := db.Setting.Update().Where(setting.IDEQ(DisabledRulesSettingKey)).SetValue(raw).Save(ctx)
	if err == nil && n == 0 {
		err = db.Setting.Create().SetID(DisabledRulesSettingKey).SetValue(raw).Exec(ctx)
	}
	return err
}

// SetDisabled 在行锁下把一条内置规则加入或移出禁用清单：两个管理员同时各改一条，读改写不能互相覆盖
func SetDisabled(ctx context.Context, db *ent.Client, id string, disabled bool) error {
	return SetDisabledAudited(ctx, db, id, disabled, nil)
}

// SetDisabledAudited 在禁用设置同一事务中执行必要审计。
func SetDisabledAudited(ctx context.Context, db *ent.Client, id string, disabled bool, record func(context.Context, *ent.Client) error) error {
	// 行不存在时没有东西可锁，先占位；并发占位撞主键的那个不用管，行已经在了
	if err := db.Setting.Create().SetID(DisabledRulesSettingKey).SetValue(json.RawMessage("[]")).Exec(ctx); err != nil && !ent.IsConstraintError(err) {
		return err
	}
	tx, err := db.Tx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Setting.Query().Where(setting.IDEQ(DisabledRulesSettingKey)).Where(func(q *sql.Selector) { q.ForUpdate() }).Only(ctx); err != nil {
		return err
	}
	current, err := LoadDisabled(ctx, tx.Client())
	if err != nil {
		return err
	}
	next := slices.DeleteFunc(current, func(item string) bool { return item == id })
	if disabled {
		next = append(next, id)
	}
	if err := SaveDisabled(ctx, tx.Client(), next); err != nil {
		return err
	}
	if record != nil {
		if err := record(ctx, tx.Client()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

type Loader struct {
	DB    *ent.Client
	Rules *sigma.Overlay

	reloadMu    sync.Mutex
	mu          sync.Mutex
	fingerprint string
	failed      map[string]string
}

// Reload 读出启用的自定义规则与被禁用的内置规则，内容没变就不动；读库失败保留当前已加载状态。
func (l *Loader) Reload(ctx context.Context) error {
	l.reloadMu.Lock()
	defer l.reloadMu.Unlock()

	rows, err := l.DB.CustomRule.Query().Where(customrule.Enabled(true)).All(ctx)
	if err != nil {
		return err
	}
	disabled, err := LoadDisabled(ctx, l.DB)
	if err != nil {
		return err
	}
	sources := make(map[string]string, len(rows))
	ids := make([]string, 0, len(rows))
	for _, r := range rows {
		sources[r.ID] = r.Content
		ids = append(ids, r.ID)
	}
	sort.Strings(ids)
	sort.Strings(disabled)
	h := sha256.New()
	for _, id := range ids {
		fmt.Fprintf(h, "%s\x00%s\x00", id, sources[id])
	}
	h.Write([]byte("\x01"))
	for _, id := range disabled {
		fmt.Fprintf(h, "%s\x00", id)
	}
	fp := fmt.Sprintf("%x", h.Sum(nil))

	l.mu.Lock()
	defer l.mu.Unlock()
	if fp == l.fingerprint {
		return nil
	}
	l.Rules.SetDisabled(disabled)
	errs := l.Rules.SetCustom(sources)
	failed := make(map[string]string, len(errs))
	for id, err := range errs {
		failed[id] = err.Error()
		slog.Warn("自定义规则加载失败", "id", id, "err", err)
	}
	l.fingerprint, l.failed = fp, failed
	slog.Info("自定义规则已加载", "loaded", len(sources)-len(failed), "failed", len(failed), "disabledBuiltin", len(disabled))
	return nil
}

// Run 各节点都跑：每个节点各自求值，都要拿到最新规则。
func (l *Loader) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := l.Reload(ctx); err != nil && ctx.Err() == nil {
				slog.Error("读取自定义规则失败，保留当前规则", "err", err)
			}
		}
	}
}

// Failed 本节点上次加载失败的规则与原因（规则目录升级后旧写法不再支持时会出现）
func (l *Loader) Failed() map[string]string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make(map[string]string, len(l.failed))
	for id, why := range l.failed {
		out[id] = why
	}
	return out
}
