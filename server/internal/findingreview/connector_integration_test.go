//go:build integration

package findingreview

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/alert"
	"openxdr/server/internal/findings"
)

// 现象是否消失只看第一方告警：连接器碰上同一条内置规则的命中不能拖住待办
func TestSubsidedIgnoresConnectorHits(t *testing.T) {
	db, s, f, c, alertAt := resolutionFixture(t)
	var seen []string
	server, endpoint := stubReviewer(t, c, true, &seen)
	defer server.Close()
	alertAt("rule", time.Hour)
	db.Alert.Update().Where(alert.RuleIDEQ("rule")).SetIntegrationID(uuid.New()).ExecX(t.Context())
	for _, h := range []int{72, 73, 74} {
		alertAt("rule", time.Duration(h)*time.Hour)
	}
	ok, why, err := (&Reviewer{DB: db, Endpoint: endpoint}).Review(t.Context(), s, f, []*ent.Command{c}, findings.Resolution{Kind: "subsided", Rules: []string{"rule"}})
	if !ok || err != nil || strings.Contains(why, "需安静") {
		t.Fatalf("第一方已安静三天，应通过：%v %q %v", ok, why, err)
	}
}
