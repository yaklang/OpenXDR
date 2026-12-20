package runparam

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"entgo.io/ent/dialect/sql"

	"openxdr/server/ent"
	"openxdr/server/ent/predicate"
	"openxdr/server/ent/setting"
)

const keyPrefix = "runparam."

// Source 生效值的来源
type Source string

const (
	FromDefault Source = "default"
	FromConsole Source = "console"
	FromEnv     Source = "env"
)

// Entry 控制台看到的一项：登记信息 + 生效值与来源
type Entry struct {
	Param
	Value  string `json:"value"`
	Source Source `json:"source"`
}

// Store 生效值 = 环境变量（非空即锁定）> 控制台 > 默认。控制台的值每个节点各自轮询，
// 保存的节点立即生效，其余节点下一轮（Interval）生效
type Store struct {
	DB       *ent.Client
	Interval time.Duration
	env      map[string]string

	mu      sync.RWMutex
	console map[string]string
	// changed 每次生效值变化时关闭并换新，Reloading 据此重建后台任务
	changed chan struct{}
}

// New 读取并校验环境变量：锁定值写错了拒绝启动，而不是悄悄退回默认
func New(db *ent.Client) (*Store, error) {
	s := &Store{DB: db, Interval: 10 * time.Second, env: map[string]string{}, console: map[string]string{}, changed: make(chan struct{})}
	for _, p := range Registry {
		raw := strings.TrimSpace(os.Getenv(p.Key))
		if raw == "" {
			continue
		}
		v, err := p.normalize(raw)
		if err != nil {
			return nil, fmt.Errorf("环境变量 %w", err)
		}
		s.env[p.Key] = v
	}
	return s, nil
}

// Refresh 从库里重读控制台的值。读不到就保留上一次的，不让一次数据库抖动把参数打回默认
func (s *Store) Refresh(ctx context.Context) error {
	rows, err := s.DB.Setting.Query().Where(predicate.Setting(sql.FieldHasPrefix(setting.FieldID, keyPrefix))).All(ctx)
	if err != nil {
		return err
	}
	next := map[string]string{}
	for _, r := range rows {
		key := strings.TrimPrefix(r.ID, keyPrefix)
		p, ok := byKey[key]
		var raw string
		if !ok || json.Unmarshal(r.Value, &raw) != nil {
			continue
		}
		// 库里的值也要过校验：版本回退后范围变了，宁可用默认也不用越界值
		if v, err := p.normalize(raw); err == nil {
			next[key] = v
		} else {
			slog.Warn("运行参数取值无效，按默认处理", "key", key, "err", err)
		}
	}
	s.apply(next)
	return nil
}

// apply 换上新的控制台值；有变化才通知 Reloading
func (s *Store) apply(next map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !maps.Equal(s.console, next) {
		s.console = next
		close(s.changed)
		s.changed = make(chan struct{})
	}
}

// Run 周期刷新；启动时由调用方先 Refresh 一次
func (s *Store) Run(ctx context.Context) {
	t := time.NewTicker(s.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.Refresh(ctx); err != nil {
				slog.Warn("刷新运行参数失败", "err", err)
			}
		}
	}
}

// Get 生效值；未登记的键是编码错误，直接 panic 暴露
func (s *Store) Get(key string) string {
	v, _ := s.resolve(key)
	return v
}

func (s *Store) resolve(key string) (string, Source) {
	p, ok := byKey[key]
	if !ok {
		panic("runparam: 未登记的参数 " + key)
	}
	if v, ok := s.env[key]; ok {
		return v, FromEnv
	}
	s.mu.RLock()
	v, ok := s.console[key]
	s.mu.RUnlock()
	if ok {
		return v, FromConsole
	}
	return p.Default, FromDefault
}

// Int 生效值都已校验过，转换不会失败
func (s *Store) Int(key string) int {
	n, _ := strconv.Atoi(s.Get(key))
	return n
}

func (s *Store) Bool(key string) bool { return s.Get(key) == "true" }

// Minutes 等把整数参数换成时长
func (s *Store) Seconds(key string) time.Duration { return time.Duration(s.Int(key)) * time.Second }
func (s *Store) Minutes(key string) time.Duration { return time.Duration(s.Int(key)) * time.Minute }
func (s *Store) Hours(key string) time.Duration   { return time.Duration(s.Int(key)) * time.Hour }
func (s *Store) Days(key string) time.Duration    { return time.Duration(s.Int(key)) * 24 * time.Hour }

// List 全部登记参数的生效值与来源，按登记顺序
func (s *Store) List() []Entry {
	out := make([]Entry, len(Registry))
	for i, p := range Registry {
		v, src := s.resolve(p.Key)
		out[i] = Entry{Param: p, Value: v, Source: src}
	}
	return out
}

// Change 一项改动：Reset 为真时删掉控制台的值，回到默认
type Change struct {
	Key   string
	Value string
	Reset bool
}

// Save 校验全部改动后在一个事务里写入，返回规范化后的改动（审计用）。
// 锁定或未登记的键、越界的值整批拒绝，不做半截保存
func (s *Store) Save(ctx context.Context, changes []Change) ([]Change, error) {
	var out []Change
	for _, c := range changes {
		p, ok := byKey[c.Key]
		if !ok {
			return nil, fmt.Errorf("%w：未知参数 %s", ErrInvalid, c.Key)
		}
		if _, locked := s.env[c.Key]; locked {
			return nil, fmt.Errorf("%s：%w", c.Key, ErrLocked)
		}
		if !c.Reset {
			v, err := p.normalize(c.Value)
			if err != nil {
				return nil, err
			}
			c.Value = v
		}
		out = append(out, c)
	}
	tx, err := s.DB.Tx(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	for _, c := range out {
		id := keyPrefix + c.Key
		if c.Reset {
			if _, err := tx.Setting.Delete().Where(setting.IDEQ(id)).Exec(ctx); err != nil {
				return nil, err
			}
			continue
		}
		value, _ := json.Marshal(c.Value)
		n, err := tx.Setting.Update().Where(setting.IDEQ(id)).SetValue(value).Save(ctx)
		if err == nil && n == 0 {
			err = tx.Setting.Create().SetID(id).SetValue(value).Exec(ctx)
		}
		if err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, s.Refresh(ctx)
}

// Reloading 包装 cluster.RunLeader 的任务：按当前参数 build 出任务运行，keys 里任一项生效值变了
// 就取消重建。build 返回 nil 表示按当前参数不运行（如阈值为 0 关闭），等参数变了再看
func (s *Store) Reloading(keys []string, build func() func(context.Context)) func(context.Context) {
	for _, k := range keys {
		s.Get(k) // 未登记的键启动即 panic
	}
	return func(ctx context.Context) {
		for ctx.Err() == nil {
			snap, changed := s.snapshot(keys)
			runCtx, cancel := context.WithCancel(ctx)
			done := make(chan struct{})
			go func() {
				defer close(done)
				if run := build(); run != nil {
					run(runCtx)
				} else {
					<-runCtx.Done()
				}
			}()
			ended := s.waitChange(runCtx, keys, snap, changed, done)
			cancel()
			<-done
			if ended {
				return
			}
			slog.Info("运行参数已变更，重建后台任务", "keys", keys)
		}
	}
}

func (s *Store) snapshot(keys []string) ([]string, <-chan struct{}) {
	s.mu.RLock()
	changed := s.changed
	s.mu.RUnlock()
	vals := make([]string, len(keys))
	for i, k := range keys {
		vals[i] = s.Get(k)
	}
	return vals, changed
}

// waitChange 等到 keys 的生效值变化（返回 false，需要重建）或任务自己结束、ctx 取消（返回 true）
func (s *Store) waitChange(ctx context.Context, keys, snap []string, changed <-chan struct{}, done <-chan struct{}) bool {
	for {
		select {
		case <-ctx.Done():
			return true
		case <-done:
			return true
		case <-changed:
			var cur []string
			cur, changed = s.snapshot(keys)
			if !slices.Equal(cur, snap) {
				return false
			}
		}
	}
}
