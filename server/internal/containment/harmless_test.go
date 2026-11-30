package containment

import (
	"encoding/json"
	"testing"
	"time"

	"openxdr/server/ent"
)

// 只有误报结案、或研判覆盖了这条告警的良性结论才算无害；拿不准的一律仍当攻击迹象
func TestHarmless(t *testing.T) {
	at := time.Date(2026, 11, 30, 3, 0, 0, 0, time.UTC)
	after, before := at.Add(time.Minute), at.Add(-time.Minute)
	benign, suspicious := json.RawMessage(`{"verdict":"benign"}`), json.RawMessage(`{"verdict":"suspicious"}`)
	inc := func(status string, v json.RawMessage, triaged *time.Time) *ent.Incident {
		return &ent.Incident{Status: status, AiVerdict: v, TriagedAt: triaged}
	}
	for name, c := range map[string]struct {
		inc  *ent.Incident
		rule string
		sev  int16
		want bool
	}{
		"误报结案":       {inc("false_positive", suspicious, &before), "r", 5, true},
		"研判良性":       {inc("triaged", benign, &after), "r", 4, true},
		"研判之后又有命中":   {inc("triaged", benign, &before), "r", 4, false},
		"严重级不认良性研判":  {inc("triaged", benign, &after), "r", 5, false},
		"触发处置的信号":    {inc("triaged", benign, &after), "signal", 4, false},
		"信号即使按误报结案":  {inc("false_positive", benign, &after), "signal", 4, false},
		"可疑":         {inc("triaged", suspicious, &after), "r", 4, false},
		"已关闭（含已遏制的）": {inc("closed", benign, &after), "r", 4, false},
		"重开待研判":      {inc("open", benign, &after), "r", 4, false},
		"没有研判结论":     {inc("triaged", nil, &after), "r", 4, false},
		"没有归入事件":     {nil, "r", 4, false},
	} {
		a := &ent.Alert{RuleID: c.rule, Severity: c.sev, Ts: at.Add(-time.Hour), LastTs: &at}
		a.Edges.Incident = c.inc
		if got := harmless(a, "signal"); got != c.want {
			t.Errorf("%s：得到 %v，应为 %v", name, got, c.want)
		}
	}
}
