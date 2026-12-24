package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"openxdr/server/ent"
	"openxdr/server/ent/setting"
)

const settingKey = "notify"

// sinceKey 通知启用的时刻，见 since
const sinceKey = "notify.since"

// burstsKey 同规则节流的窗口与攒下的消息，见 Notifier.bursts
const burstsKey = "notify.bursts"

// Target 推送目标。
type Target struct {
	URL string `json:"url"`
	// generic / dingtalk / feishu / wecom
	Format string `json:"format"`
	// 拼进消息的控制台链接前缀，如 https://xdr.example.com
	LinkBase string `json:"linkBase"`
	// 低于该级别的事件不推送，0 表示全推。降噪的最后一道闸
	MinSeverity int16 `json:"minSeverity"`
}

// Settings 推送目标以控制台保存的为准，从没保存过时用环境变量给的 Default。
type Settings struct {
	DB      *ent.Client
	SQL     *sql.DB
	Default Target

	mu   sync.Mutex
	last *Target
}

// Current 当前推送目标，发通知都用它。读库失败或配置损坏时沿用上次读到的，从没读到过就报错。
// 不能退回 Default：控制台配过的部署里它多半是空的，等于悄悄停掉通知，调用方还以为发出去了
func (s *Settings) Current(ctx context.Context) (Target, error) {
	t, err := s.read(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil {
		s.last = &t
		return t, nil
	}
	if s.last != nil {
		slog.Error("读取通知配置失败，沿用上次结果", "err", err)
		return *s.last, nil
	}
	return Target{}, fmt.Errorf("读取通知配置失败: %w", err)
}

func (s *Settings) read(ctx context.Context) (Target, error) {
	row, err := s.DB.Setting.Get(ctx, settingKey)
	if ent.IsNotFound(err) {
		return s.Default, nil
	}
	if err != nil {
		return Target{}, err
	}
	var t Target
	return t, json.Unmarshal(row.Value, &t)
}

// Load 给展示用：Current 拿不到时返回环境变量给的默认值
func (s *Settings) Load(ctx context.Context) Target {
	t, err := s.Current(ctx)
	if err != nil {
		slog.Error("读取通知配置失败，展示默认值", "err", err)
		return s.Default
	}
	return t
}

// since 通知启用的时刻，早于它创建的事件不补发。存在库里：只记在进程内的话，每次重启或换节点都会变成当前时间，
// 在等研判、等重试的事件，以及之后才升级的旧事件，都会被当成历史落上已通知标记，实际没有发出去。
// 首次记录时，控制台配过的以保存时间为准，用环境变量的从现在算
func (s *Settings) since(ctx context.Context) (time.Time, error) {
	for attempt := 0; ; attempt++ {
		row, err := s.DB.Setting.Get(ctx, sinceKey)
		if err == nil {
			var at time.Time
			if err := json.Unmarshal(row.Value, &at); err != nil || at.IsZero() {
				return time.Time{}, fmt.Errorf("通知启用时刻损坏: %v", err)
			}
			return at, nil
		}
		if !ent.IsNotFound(err) {
			return time.Time{}, err
		}
		at := time.Now()
		saved, err := s.DB.Setting.Get(ctx, settingKey)
		if err == nil {
			at = saved.UpdatedAt
		} else if !ent.IsNotFound(err) {
			return time.Time{}, err
		}
		value, _ := json.Marshal(at)
		err = s.DB.Setting.Create().SetID(sinceKey).SetValue(value).Exec(ctx)
		if err == nil {
			return at, nil
		}
		// 另一个节点同时记下了：以库里的为准
		if !ent.IsConstraintError(err) || attempt > 0 {
			return time.Time{}, err
		}
	}
}

// clearEnabled 通知停用：再启用时重新起算，停用前攒下的与停用期间的事件都不补发
func (s *Settings) clearEnabled(ctx context.Context) error {
	_, err := s.DB.Setting.Delete().Where(setting.IDIn(sinceKey, burstsKey, dailyKey, "notify-severe-benign", "notify-questions")).Exec(ctx)
	return err
}

// loadBursts 读出节流状态。读库失败报错，本轮不推；内容损坏只能从头算，不能让通知一直停着
func (s *Settings) loadBursts(ctx context.Context) (map[string]*burst, error) {
	row, err := s.DB.Setting.Get(ctx, burstsKey)
	if ent.IsNotFound(err) {
		return map[string]*burst{}, nil
	}
	if err != nil {
		return nil, err
	}
	var out map[string]*burst
	if err := json.Unmarshal(row.Value, &out); err != nil || out == nil {
		slog.Error("通知节流状态损坏，从头算", "err", err)
		return map[string]*burst{}, nil
	}
	return out, nil
}

func (s *Settings) saveBursts(ctx context.Context, bursts map[string]*burst) error {
	value, err := json.Marshal(bursts)
	if err != nil {
		return err
	}
	n, err := s.DB.Setting.Update().Where(setting.IDEQ(burstsKey)).SetValue(value).Save(ctx)
	if err == nil && n == 0 {
		err = s.DB.Setting.Create().SetID(burstsKey).SetValue(value).Exec(ctx)
	}
	return err
}

// Save 换了推送地址或格式时，旧渠道的连续失败不再代表新渠道，清零
func (s *Settings) Save(ctx context.Context, t Target) error {
	value, err := json.Marshal(t)
	if err != nil {
		return err
	}
	old := s.Load(ctx)
	n, err := s.DB.Setting.Update().Where(setting.IDEQ(settingKey)).SetValue(value).Save(ctx)
	if err == nil && n == 0 {
		err = s.DB.Setting.Create().SetID(settingKey).SetValue(value).Exec(ctx)
	}
	if err == nil && (old.URL != t.URL || old.Format != t.Format) {
		st := s.state(ctx)
		st.ConsecutiveFailures, st.LastError = 0, ""
		s.saveState(ctx, st)
		if s.SQL != nil {
			_, err = s.SQL.ExecContext(ctx, `UPDATE settings SET value=value #- '{Health,consecutiveFailures}' #- '{Health,lastError}' WHERE id=$1`, dailyKey)
		}
	}
	return err
}
