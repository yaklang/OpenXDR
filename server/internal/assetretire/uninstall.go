package assetretire

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"openxdr/server/ent"
	"openxdr/server/internal/audit"
)

// Uninstalled 卸载 agent 的指令回执成功：把主机下线，记在下发人名下。agent 几秒后才停掉自己，
// 先下线，它最后上报的停止与卸载动作就进不来，不会被当成篡改告警。失败只记日志，管理员仍可手动下线
func Uninstalled(ctx context.Context, db *ent.Client, cmd *ent.Command, now time.Time) {
	a, err := db.Asset.Get(ctx, cmd.AssetID)
	if err != nil {
		slog.Error("卸载 agent 后读取主机失败，需手动下线", "command", cmd.ID, "err", err)
		return
	}
	reason := "已卸载 agent（指令 " + cmd.ID.String() + "）"
	if _, err := Retire(ctx, db, a, cmd.IssuedBy, reason, now); err != nil {
		if !errors.Is(err, ErrRetired) {
			slog.Error("卸载 agent 后下线主机失败，需手动下线", "asset", a.ID, "command", cmd.ID, "err", err)
		}
		return
	}
	audit.System(ctx, db, "asset_retired", a.ID.String(), a.Hostname+" "+reason)
}
