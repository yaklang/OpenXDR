package api

import (
	"context"
	"net/http"

	"openxdr/server/ent"
	"openxdr/server/internal/audit"
)

// mutateRule 规则变更与审计在同一事务，审计失败绝不提交全局检测配置。
func mutateRule(r *http.Request, db *ent.Client, action, target, detail string, change func(context.Context, *ent.Client) error) error {
	ctx := r.Context()
	tx, err := db.Tx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := change(ctx, tx.Client()); err != nil {
		return err
	}
	if err := audit.Checked(ctx, tx.AuditLog.Create(), audit.Actor(ctx), audit.RemoteAddr(r), action, target, detail); err != nil {
		return err
	}
	return tx.Commit()
}
