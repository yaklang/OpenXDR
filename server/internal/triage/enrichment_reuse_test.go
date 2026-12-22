package triage

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/google/uuid"

	"openxdr/server/ent"
)

func evidenceAlert(asset *uuid.UUID, sev int16, count int, raw string) *ent.Alert {
	a := &ent.Alert{ID: uuid.New(), RuleID: "r", Severity: sev, Count: count, AssetID: asset}
	a.Edges.Event = &ent.Event{Raw: json.RawMessage(raw)}
	return a
}

// 证据变没变的口径：普通规则只看规则、主机、容器；高危、高危例外与资产不明的看事件内容。
func TestEvidenceLines(t *testing.T) {
	host := uuid.New()
	base := `{"container":{"uid":"c1"},"process":{"pid":1,"uid":"g1","cmd_line":"id"},"src_endpoint":{"ip":"10.0.0.1","port":1}}`
	again := `{"container":{"uid":"c1"},"process":{"pid":2,"uid":"g2","cmd_line":"id"},"src_endpoint":{"ip":"10.0.0.1","port":2}}`
	command := `{"container":{"uid":"c1"},"process":{"pid":1,"uid":"g1","cmd_line":"whoami"},"src_endpoint":{"ip":"10.0.0.1","port":1}}`
	source := `{"container":{"uid":"c1"},"process":{"pid":1,"uid":"g1","cmd_line":"id"},"src_endpoint":{"ip":"10.0.0.2","port":1}}`
	container := `{"container":{"uid":"c2"},"process":{"pid":1,"uid":"g1","cmd_line":"id"},"src_endpoint":{"ip":"10.0.0.1","port":1}}`
	for _, tc := range []struct {
		name     string
		asset    *uuid.UUID
		sev      int16
		critical bool
		count    int
		raw      string
		same     bool
	}{
		{"普通规则换命令", &host, 2, false, 1, command, true},
		{"普通规则折叠命中", &host, 2, false, 9, base, true},
		{"普通规则换容器", &host, 2, false, 1, container, false},
		{"高危只换进程号与端口", &host, 5, false, 1, again, true},
		{"高危换命令", &host, 5, false, 1, command, false},
		{"高危换来源", &host, 5, false, 1, source, false},
		{"高危折叠命中", &host, 5, false, 2, base, false},
		{"高危例外换命令", &host, 2, true, 1, command, false},
		{"资产不明换命令", nil, 2, false, 1, command, false},
	} {
		before := evidenceLines(evidenceAlert(tc.asset, tc.sev, 1, base), tc.critical)
		after := evidenceLines(evidenceAlert(tc.asset, tc.sev, tc.count, tc.raw), tc.critical)
		if slices.Equal(before, after) != tc.same {
			t.Errorf("%s: 期望相同=%v\n%v\n%v", tc.name, tc.same, before, after)
		}
	}
}
