//go:build integration

package containment

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/containment"
)

// 看过连接器内容得出的良性不能让续租复核把第一方告警当成无害
func TestHarmlessRejectsExternalVerdict(t *testing.T) {
	now := time.Now()
	al := func(verdict string) *ent.Alert {
		a := &ent.Alert{RuleID: "rule-x", Severity: 3, Ts: now.Add(-time.Hour)}
		a.Edges.Incident = &ent.Incident{Status: "triaged", TriagedAt: &now, AiVerdict: json.RawMessage(verdict)}
		return a
	}
	if !harmless(al(`{"verdict":"benign"}`), "s") {
		t.Fatal("第一方良性照旧算无害")
	}
	if harmless(al(`{"verdict":"benign","external_evidence":true}`), "s") {
		t.Fatal("外部内容影响过的良性不应算无害")
	}
}

// 因为外部证据改成只提出的，处置记录里要写明原因；第一方事件不带这句
func TestHeldReasonNamesExternalEvidence(t *testing.T) {
	for _, external := range []bool{true, false} {
		f := setup(t)
		web := f.host(t, "web", "10.66.1.183", nil, "")
		alerts := []*ent.Alert{f.alertOn(t, web, "rule-x", 1007, "", curlShell)}
		if external {
			ext := f.alertOn(t, web, "ext:a:1", 2004, "", `{}`)
			f.client.Alert.UpdateOne(ext).SetIntegrationID(uuid.New()).ExecX(f.ctx)
			alerts = append(alerts, ext)
		}
		f.incidentWith(t, "malicious", 99, alerts...)
		if err := f.verdictEngine().Tick(f.ctx); err != nil {
			t.Fatal(err)
		}
		c := f.client.Containment.Query().Where(containment.TargetEQ("203.0.113.7")).OnlyX(f.ctx)
		if strings.Contains(c.Reason, "第三方连接器") != external {
			t.Fatalf("external=%v 理由：%s", external, c.Reason)
		}
	}
}
