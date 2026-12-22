package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"openxdr/server/internal/airuntime"
	"openxdr/server/internal/cluster"
)

const aiAlertKey = "notify.ai"

type AIAlerts struct {
	db   *sql.DB
	wake chan struct{}
}

func NewAIAlerts(db *sql.DB) *AIAlerts { return &AIAlerts{db: db, wake: make(chan struct{}, 1)} }

type aiNotice struct {
	ID, Title, Body, Path string
	Until                 int64
}

type aiState struct {
	Down    airuntime.ModelScope
	Since   time.Time
	Day     string
	Pending []aiNotice
}

// 每轮事件通知按主键读一次共享状态。尚无记录或读取失败时照常等研判。
func (a *AIAlerts) platformDown(ctx context.Context) bool {
	var down airuntime.ModelScope
	err := a.db.QueryRowContext(ctx, `SELECT value->>'Down' FROM settings WHERE id=$1`, aiAlertKey).Scan(&down)
	return err == nil && down&airuntime.PlatformModels != 0
}

// Observe 在主备全部失败或真实调用成功时同步记状态，网络投递与模型调用解耦。
func (a *AIAlerts) Observe(scope airuntime.ModelScope, reason airuntime.Outage) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := a.observe(ctx, scope, reason, time.Now()); err != nil {
		slog.Error("记录模型可用性失败", "err", err)
	}
}

func (a *AIAlerts) observe(ctx context.Context, scope airuntime.ModelScope, reason airuntime.Outage, now time.Time) error {
	return a.change(ctx, reason != 0, func(s *aiState) {
		old := s.Down
		if reason != 0 {
			s.Down |= scope
		} else {
			s.Down &^= scope
		}
		switch {
		case old == 0 && s.Down != 0:
			s.Since = now
			impact := "事件研判暂停，事件保留待判"
			if scope == airuntime.AssistantModels {
				impact = "AI 助手和定时任务可能无法完成"
			}
			s.Pending = append(s.Pending, aiNotice{
				ID: uuid.NewString(), Title: "AI 模型不可用", Path: "/settings?tab=ai",
				Body: fmt.Sprintf("%s，主备模型均不可用。%s。请在供应商控制台核对余额与授权，并在系统设置 → AI 模型检查密钥和备用模型。", reason, impact),
			})
		case old != 0 && s.Down == 0:
			s.Pending = append(s.Pending, aiNotice{
				ID: uuid.NewString(), Title: "AI 模型已恢复", Path: "/settings?tab=ai",
				Body: fmt.Sprintf("模型调用已成功，断服持续 %s。待判事件按队列继续处理。", max(time.Second, now.Sub(s.Since).Round(time.Second))),
			})
		}
	})
}

// 状态变更和待投递消息在同一行提交。只锁短事务，不让慢 Webhook 拖住研判。
func (a *AIAlerts) change(ctx context.Context, create bool, update func(*aiState)) error {
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if create {
		if _, err = tx.ExecContext(ctx, `INSERT INTO settings(id,value,updated_at) VALUES($1,'{}',now()) ON CONFLICT DO NOTHING`, aiAlertKey); err != nil {
			return err
		}
	}
	var raw []byte
	err = tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE id=$1 AND ($2 OR (value->>'Down')::int <> 0) FOR UPDATE`, aiAlertKey, create).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var s aiState
	if err = json.Unmarshal(raw, &s); err != nil {
		return err
	}
	old := s
	update(&s)
	if old.Down == s.Down && old.Day == s.Day {
		return nil
	}
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE settings SET value=$2,updated_at=now() WHERE id=$1`, aiAlertKey, data); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	select {
	case a.wake <- struct{}{}:
	default:
	}
	return nil
}

// 每节点收到本地变化立即投递，启动和定时补发覆盖停机、切主和渠道失败。
func (a *AIAlerts) Run(ctx context.Context, hook *Webhook) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		if err := a.flush(ctx, hook, time.Now()); err != nil && ctx.Err() == nil {
			slog.Error("AI 告警推送失败", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-a.wake:
		case <-tick.C:
		}
	}
}

func (a *AIAlerts) flush(ctx context.Context, hook *Webhook, now time.Time) error {
	return cluster.WithLock(ctx, a.db, aiAlertKey, func() error {
		for {
			var raw []byte
			err := a.db.QueryRowContext(ctx, `SELECT value->'Pending'->0 FROM settings WHERE id=$1`, aiAlertKey).Scan(&raw)
			if errors.Is(err, sql.ErrNoRows) || err == nil && len(raw) == 0 {
				return nil
			}
			if err != nil {
				return err
			}
			var msg aiNotice
			if err = json.Unmarshal(raw, &msg); err != nil {
				return err
			}
			// 未配置和已过期的消息直接出队。必须读到最新配置，不能凭缓存丢弃。
			if msg.Until == 0 || now.Unix() < msg.Until {
				target, err := hook.Settings.read(ctx)
				if err != nil {
					return err
				}
				if target.URL != "" {
					err = hook.sendTo(ctx, target, msg.Title, msg.Body, msg.Path, msg.ID)
					hook.Settings.Record(ctx, err)
					if err != nil {
						return err
					}
				}
			}
			// 若回执后、出队前进程退出，重投沿用同一个幂等键。
			if _, err = a.db.ExecContext(ctx, `UPDATE settings SET value=value #- '{Pending,0}',updated_at=now() WHERE id=$1 AND value#>>'{Pending,0,ID}'=$2`, aiAlertKey, msg.ID); err != nil {
				return err
			}
		}
	})
}
