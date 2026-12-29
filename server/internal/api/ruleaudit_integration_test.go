//go:build integration

package api

import (
	"context"
	"errors"
	"testing"

	"openxdr/server/ent"
	"openxdr/server/internal/customrule"
	"openxdr/server/internal/sigma"
	"openxdr/server/internal/testdb"
)

func TestRuleImportAuditFailureRollsBack(t *testing.T) {
	ctx, db := testdb.New(t)
	db.AuditLog.Use(func(next ent.Mutator) ent.Mutator {
		return ent.MutateFunc(func(context.Context, ent.Mutation) (ent.Value, error) {
			return nil, errors.New("模拟审计写入失败")
		})
	})
	overlay := &sigma.Overlay{Base: &sigma.Engine{}}
	handler := asAdmin(CustomRules(db, overlay, &customrule.Loader{DB: db, Rules: overlay}))
	w := uploadRules(t, handler, map[string][]byte{"rule.yml": []byte(markerRule("audit-rollback-rule"))}, false)
	if w.Code != 500 || db.CustomRule.Query().CountX(ctx) != 0 {
		t.Fatalf("审计失败必须回滚规则，status=%d", w.Code)
	}
}
