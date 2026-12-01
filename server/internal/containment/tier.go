package containment

import (
	"context"
	"encoding/json"
	"slices"

	"openxdr/server/ent"
	"openxdr/server/ent/zone"
	"openxdr/server/internal/assetmap"
)

// 处置等级，与 zones.response_tier / assets.response_tier 的取值一致
const (
	TierLab        = "lab"
	TierProduction = "production"
	TierCore       = "core"
)

func tierName(t string) string {
	return map[string]string{TierLab: "实验等级", TierProduction: "生产等级", TierCore: "核心等级"}[t]
}

// tier 资产的处置等级与依据，优先级：跑着 OpenXDR server 的一律核心 > 人工指定（锁定）> 所在区域指定 > AI 定级 > 默认生产。
// 监听清单是 agent 报的，失陷主机能把自己伪造成核心；核心只让它自己免于隔离，受害方照样封锁它
func (e *Engine) tier(ctx context.Context, a *ent.Asset) (string, string, error) {
	return EffectiveTier(ctx, e.DB, a)
}

// EffectiveTier 按响应引擎的统一优先级解析资产等级，查询失败时交由调用方拒绝操作。
// 管理员显式锁定的 response_tier 优先级高于主机自报监听清单，防止失陷主机伪造进程名绕过自动处置。
func EffectiveTier(ctx context.Context, db *ent.Client, a *ent.Asset) (string, string, error) {
	if a.ResponseTier != nil && slices.Contains(a.LockedFields, "response_tier") {
		return string(*a.ResponseTier), "人工指定", nil
	}
	if runsServer(a.Listening) {
		return TierCore, "运行 OpenXDR server", nil
	}
	if a.GroupID != nil {
		zones, err := db.Zone.Query().Where(zone.GroupIDEQ(*a.GroupID)).All(ctx)
		if err != nil {
			return "", "", err
		}
		if z, _ := assetmap.ZoneOf(a, zones); z.ID != nil {
			for _, row := range zones {
				if row.ID == *z.ID && row.ResponseTier != nil {
					return string(*row.ResponseTier), "区域 " + row.Name, nil
				}
			}
		}
	}
	if a.ResponseTier != nil {
		why := "AI 定级"
		if a.ResponseTierReason != nil {
			why += "：" + *a.ResponseTierReason
		}
		return string(*a.ResponseTier), why, nil
	}
	return TierProduction, "默认", nil
}

// RunsServer 资产上跑着 OpenXDR server（平台节点）
func RunsServer(a *ent.Asset) bool { return runsServer(a.Listening) }

func runsServer(listening json.RawMessage) bool {
	var ports []struct {
		Process string `json:"process"`
		Port    uint16 `json:"port"`
		Addr    string `json:"addr"`
	}
	if json.Unmarshal(listening, &ports) != nil {
		return false
	}
	for _, p := range ports {
		if p.Process != "openxdr-server" {
			continue
		}
		if p.Port != 8080 && p.Port != 8081 {
			continue
		}
		if p.Addr == "127.0.0.1" || p.Addr == "::1" {
			continue
		}
		return true
	}
	return false
}
