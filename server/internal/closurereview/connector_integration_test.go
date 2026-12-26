//go:build integration

package closurereview

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/internal/intel"
	"openxdr/server/internal/sigma"
)

// 含连接器内容的事件在降噪之前就转人工：不能因为连接器告警被当成噪声剔掉就结案
func TestExternalIncidentNeverAutoCloses(t *testing.T) {
	for name, edit := range map[string]func(*fixture){
		"连接器告警全是噪声": func(f *fixture) {
			f.db.Alert.UpdateOneID(f.al.ID).SetRuleID(staleRuleID).SetIntegrationID(uuid.New()).ExecX(f.ctx)
		},
		"混入的连接器告警是噪声": func(f *fixture) {
			f.db.Alert.Create().SetTs(f.al.Ts).SetAssetID(f.asset.ID).SetEventID(f.ev.ID).SetIncidentID(f.inc.ID).SetSeverity(2).
				SetRuleID(staleRuleID).SetIntegrationID(uuid.New()).ExecX(f.ctx)
		},
		"结论看过连接器内容": func(f *fixture) {
			f.db.Incident.UpdateOneID(f.inc.ID).SetAiVerdict(json.RawMessage(`{"verdict":"benign","response_tier":"observe","action_codes":["review_closure","monitor"],"external_evidence":true}`)).ExecX(f.ctx)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := setupBenign(t)
			edit(f)
			rules := ruleSet(t, "evil-marker")
			f.r.Rules = func() []*sigma.Rule { return rules }
			if ok, _ := f.r.Review(f.ctx, f.inc.ID); ok || f.calls != 0 {
				t.Fatal("不应结案也不应送审", ok, f.calls)
			}
			if s := f.db.Incident.GetX(f.ctx, f.inc.ID).Status; s != "triaged" {
				t.Fatal("状态变了", s)
			}
		})
	}
	t.Run("已遏制", func(t *testing.T) {
		f, _ := setupContained(t)
		f.db.Incident.UpdateOneID(f.inc.ID).SetAiVerdict(json.RawMessage(`{"verdict":"malicious","response_tier":"contain","external_evidence":true}`)).ExecX(f.ctx)
		if ok, _ := f.r.Review(f.ctx, f.inc.ID); ok || f.calls != 0 {
			t.Fatal("不应结案也不应送审", ok, f.calls)
		}
	})
}

// 连接器流量既不能拖住第一方事件的遏制结案，也不能把结掉的翻出来
func TestContainedIgnoresConnectorActivity(t *testing.T) {
	f, _ := setupContained(t)
	noise := func() {
		ev := f.db.Event.Create().SetTs(time.Now()).SetSource("connector").SetClassUID(4001).SetAssetID(f.asset.ID).SetRaw(f.ev.Raw).SaveX(f.ctx)
		f.db.Alert.Create().SetTs(ev.Ts).SetAssetID(f.asset.ID).SetEventID(ev.ID).SetRuleID(f.al.RuleID).SetSeverity(4).SetIntegrationID(uuid.New()).ExecX(f.ctx)
	}
	noise()
	if ok, err := f.r.Review(f.ctx, f.inc.ID); !ok || err != nil {
		t.Fatal("第一方已安静，应照常结案", ok, err)
	}
	noise()
	tx, err := f.db.Tx(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := ReopenContained(f.ctx, tx, intel.ApplyStatus); err != nil {
		t.Fatal(err)
	}
	if s := tx.Incident.GetX(f.ctx, f.inc.ID).Status; s != "closed" {
		t.Fatal("连接器活动不应重开", s)
	}
}
