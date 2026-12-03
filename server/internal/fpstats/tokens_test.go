package fpstats

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/internal/suppress"
)

func cmdAlert(status, cmd, image string) *ent.Alert {
	by := "alice"
	inc := &ent.Incident{ID: uuid.New(), Status: status}
	if status == "false_positive" {
		inc.ResolvedBy = &by
	}
	raw, _ := json.Marshal(map[string]any{"process": map[string]any{"cmd_line": cmd, "file": map[string]any{"path": image}}})
	a := &ent.Alert{}
	a.Edges.Incident = inc
	a.Edges.Event = &ent.Event{Raw: raw}
	return a
}

// 各自不够数的命令行只在少数位置不同：合并成 tokens 模板，带上进程映像，按合并后的样本计门槛
func TestTokenDrafts(t *testing.T) {
	s := &Stats{MinCount: 3, MinRatio: 90}
	humans := map[string]bool{"alice": true}
	k := key{rule: "r", asset: uuid.New()}
	var alerts []*ent.Alert
	for _, port := range []string{"80", "8080", "9090"} {
		alerts = append(alerts, cmdAlert("false_positive", "nc -z 127.0.0.1 "+port, "/usr/bin/nc"))
	}
	ds := s.drafts(k, &tally{}, alerts, humans, false)
	if len(ds) != 1 {
		t.Fatalf("应合并出 1 条草案，得到 %+v", ds)
	}
	want := []suppress.Condition{{Field: "process.cmd_line", Op: "tokens", Value: "nc -z 127.0.0.1 *"}, {Field: "process.file.path", Op: "equals", Value: "/usr/bin/nc"}}
	if len(ds[0].conds) != 2 || !subset(want, ds[0].conds) || ds[0].t.counts[fp] != 3 {
		t.Fatalf("草案不对：%+v %+v", ds[0].conds, ds[0].t.counts)
	}
	if err := suppress.Validate(ds[0].conds); err != nil {
		t.Fatalf("草案应能通过新建校验：%v", err)
	}

	cases := map[string][]*ent.Alert{
		// 首词不同
		"首词": {cmdAlert("false_positive", "nc -z h 80", "/usr/bin/nc"), cmdAlert("false_positive", "ncat -z h 80", "/usr/bin/nc"), cmdAlert("false_positive", "nc.openbsd -z h 80", "/usr/bin/nc")},
		// 变化位置超过一半
		"过半": {cmdAlert("false_positive", "cp a b", "/bin/cp"), cmdAlert("false_positive", "cp c d", "/bin/cp"), cmdAlert("false_positive", "cp e f", "/bin/cp")},
		// 变化的是脚本参数
		"脚本": {cmdAlert("false_positive", "bash -c ./a.sh x", "/bin/bash"), cmdAlert("false_positive", "bash -c ./b.sh x", "/bin/bash"), cmdAlert("false_positive", "bash -c ./c.sh x", "/bin/bash")},
		// 进程映像不一致：argv[0] 可以伪造
		"映像": {cmdAlert("false_positive", "nc -z h 80", "/usr/bin/nc"), cmdAlert("false_positive", "nc -z h 81", "/tmp/nc"), cmdAlert("false_positive", "nc -z h 82", "/usr/bin/nc")},
		// 有一个判属实
		"属实": {cmdAlert("false_positive", "nc -z h 80", "/usr/bin/nc"), cmdAlert("false_positive", "nc -z h 81", "/usr/bin/nc"), cmdAlert("false_positive", "nc -z h 82", "/usr/bin/nc"), cmdAlert("closed", "nc -z h 83", "/usr/bin/nc")},
	}
	for name, alerts := range cases {
		for _, d := range s.drafts(k, &tally{}, alerts, humans, false) {
			for _, c := range d.conds {
				if c.Op == "tokens" {
					t.Errorf("%s 不该出 tokens 草案：%+v", name, d.conds)
				}
			}
		}
	}

	// 单值够数的仍出 equals 草案，排在 tokens 前面
	alerts = append(alerts[:0], cmdAlert("false_positive", "curl -s http://a/x", "/usr/bin/curl"), cmdAlert("false_positive", "curl -s http://a/x", "/usr/bin/curl"), cmdAlert("false_positive", "curl -s http://a/x", "/usr/bin/curl"))
	for _, port := range []string{"80", "8080", "9090"} {
		alerts = append(alerts, cmdAlert("false_positive", "nc -z 127.0.0.1 "+port, "/usr/bin/nc"))
	}
	ds = s.drafts(k, &tally{}, alerts, humans, false)
	if len(ds) != 2 || ds[0].conds[0].Op != "equals" || ds[1].conds[0].Op != "tokens" {
		t.Fatalf("应先 equals 后 tokens：%+v", ds)
	}
}

// tokens 模板能匹配的 equals 值或更窄的模板视为被模板覆盖
func TestCoveredTokens(t *testing.T) {
	now := time.Now()
	tpl := []suppress.Condition{{Field: "process.cmd_line", Op: "tokens", Value: "nc -z 127.0.0.1 *"}}
	eq := []suppress.Condition{{Field: "process.cmd_line", Op: "equals", Value: "nc -z 127.0.0.1 80"}}
	other := []suppress.Condition{{Field: "process.cmd_line", Op: "equals", Value: "nc -z 10.0.0.1 80"}}
	if !covered(&ent.Suppression{Status: "active", Conditions: tpl}, eq, now, 0) {
		t.Error("生效的模板应覆盖它能匹配的 equals 草案")
	}
	if covered(&ent.Suppression{Status: "active", Conditions: eq}, tpl, now, 0) {
		t.Error("生效的 equals 比模板窄，不算覆盖")
	}
	if covered(&ent.Suppression{Status: "active", Conditions: tpl}, other, now, 0) {
		t.Error("模板匹配不上的 equals 不算覆盖")
	}
	if !covered(&ent.Suppression{Status: "proposed", Conditions: eq}, tpl, now, 0) {
		t.Error("待批的 equals 与模板互相包含，算同一件事")
	}
	at := now.Add(-time.Hour)
	if !covered(&ent.Suppression{Status: "rejected", ReviewedAt: &at, Conditions: eq}, tpl, now, 24*time.Hour) {
		t.Error("拒了窄的 equals，更宽的模板不该再提")
	}
}

// 命令行里本来就有的 * 不当占位：不参与合并，首词是 * 也不越界
func TestTokenTemplatesLiteralStar(t *testing.T) {
	values := []valueTally{{value: "* a"}, {value: "* b"}, {value: "find . -name *"}, {value: "find . -name x"}}
	if got := tokenTemplates(values, func(valueTally) bool { return true }); len(got) != 0 {
		t.Errorf("带字面 * 的命令行不应并成模板: %v", got)
	}
}
