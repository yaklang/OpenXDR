package decoy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"openxdr/server/ent"
	"openxdr/server/ent/setting"
)

const configKey = "deception"

// ErrLocked 字段由环境变量 DECEPTION_ENABLED 锁定，控制台不能修改。
var ErrLocked = errors.New("该项由环境变量锁定，需改部署配置")

// Config 诱饵全局功能开关，存 settings 表，各节点实时读取，改了不用重启。
type Config struct {
	Enabled bool `json:"enabled"`
}

// View 生效值与环境变量锁定状态。
type View struct {
	Config
	Locked bool `json:"locked"`
}

// Store 环境变量 DECEPTION_ENABLED 非空即锁定值，优先于控制台；未配置时默认关闭。
type Store struct {
	DB    *ent.Client
	EnvOn string // DECEPTION_ENABLED
}

// Validate 启动时校验环境变量，写错了拒绝启动而不是静默回退。
func (s *Store) Validate() error {
	if s.EnvOn != "" && s.EnvOn != "true" && s.EnvOn != "false" {
		return fmt.Errorf("DECEPTION_ENABLED 只能是 true 或 false，实际 %q", s.EnvOn)
	}
	return nil
}

// Load 读取当前生效配置；读库失败返回错误，调用方按关闭处理（fail-closed）。
func (s *Store) Load(ctx context.Context) (View, error) {
	v := View{}
	if s.DB != nil {
		row, err := s.DB.Setting.Get(ctx, configKey)
		switch {
		case ent.IsNotFound(err):
		case err != nil:
			return View{}, err
		default:
			if err := json.Unmarshal(row.Value, &v.Config); err != nil {
				return View{}, errors.New("诱饵功能开关配置损坏")
			}
		}
	}
	if s.EnvOn != "" {
		v.Enabled, v.Locked = s.EnvOn == "true", true
	}
	return v, nil
}

// Enabled 返回诱饵功能当前是否启用；读取失败一律按关闭处理。
func (s *Store) Enabled(ctx context.Context) bool {
	if s == nil {
		return true
	}
	v, err := s.Load(ctx)
	return err == nil && v.Enabled
}

// Save 保存控制台开关；若由环境变量锁定且值不一致，返回 ErrLocked。
func (s *Store) Save(ctx context.Context, enabled bool) error {
	cur, err := s.Load(ctx)
	if err != nil {
		return err
	}
	if cur.Locked && enabled != cur.Enabled {
		return ErrLocked
	}
	value, err := json.Marshal(Config{Enabled: enabled})
	if err != nil {
		return err
	}
	n, err := s.DB.Setting.Update().Where(setting.IDEQ(configKey)).SetValue(value).Save(ctx)
	if err == nil && n == 0 {
		err = s.DB.Setting.Create().SetID(configKey).SetValue(value).Exec(ctx)
	}
	return err
}
