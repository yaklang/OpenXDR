//go:build integration

package suppressreview

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// 审计样本只取第一方命中：连接器事件碰上同一条内置规则的不混进材料
func TestSamplesExcludeConnectorHits(t *testing.T) {
	f := setup(t)
	ev := f.db.Event.Create().SetTs(time.Now()).SetClassUID(4003).SetSource("connector").SetAssetID(f.host).
		SetRaw(json.RawMessage(`{"query":{"hostname":"planted.example.org"}}`)).SaveX(f.ctx)
	f.db.Alert.Create().SetTs(time.Now()).SetRuleID("probe").SetSeverity(2).SetAssetID(f.host).SetEventID(ev.ID).SetIntegrationID(uuid.New()).ExecX(f.ctx)
	f.answer = func() (bool, string, error) { return true, "ok", nil }
	if _, _, err := f.r.Review(f.ctx, f.draft(nil, time.Now()).ID); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(f.content, "planted.example.org") || !strings.Contains(f.content, "2 次，其中条件压得住 1 次、压不住 1 次") {
		t.Fatalf("材料混进了连接器命中：\n%s", f.content)
	}
}
