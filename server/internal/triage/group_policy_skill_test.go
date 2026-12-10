package triage

import (
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"openxdr/server/ent"
)

func TestTriageGroupPolicyStrictSingleGroupIsolation(t *testing.T) {
	groupA := uuid.New()
	groupB := uuid.New()

	e := &Engine{
		GroupPolicy: func(gid uuid.UUID) string {
			if gid == groupA {
				return "STRICT_GROUP_A_TRIAGE_POLICY"
			}
			return ""
		},
	}

	// 单组事件（属于 Group A）注入 Group A 策略
	if got := e.groupPolicyFor(&groupA); got != "STRICT_GROUP_A_TRIAGE_POLICY" {
		t.Fatalf("Group A 单组事件未命中策略: %q", got)
	}
	instA := solarisInstructionsForProfile(profileTriageInvestigator, e.groupPolicyFor(&groupA))
	if !strings.Contains(instA, "STRICT_GROUP_A_TRIAGE_POLICY") {
		t.Fatalf("Group A 指令未包含专属策略")
	}

	// Group B 单组事件绝不混入 Group A 策略
	if got := e.groupPolicyFor(&groupB); got != "" {
		t.Fatalf("Group B 绝不能拿到 Group A 策略: %q", got)
	}

	// 跨组事件（incidentSingleGroupID 返回 nil）绝不注入任何单一资产组策略
	if got := e.groupPolicyFor(nil); got != "" {
		t.Fatalf("跨组事件（groupID=nil）必须返回空策略，实际 %q", got)
	}
	instMulti := solarisInstructionsForProfile(profileTriageComposite, e.groupPolicyFor(nil))
	if strings.Contains(instMulti, "STRICT_GROUP_A_TRIAGE_POLICY") {
		t.Fatalf("跨组事件指令泄露了单组策略")
	}
}

func TestSelectPinnedSkillsForIncident(t *testing.T) {
	linuxOS := "linux"
	winOS := "windows"
	cases := []struct {
		name   string
		alerts []*ent.Alert
		ctx    string
		want   []string
	}{
		{
			name: "linux_container_from_authoritative_alert_and_markdown_context",
			alerts: []*ent.Alert{{
				Severity: 5,
				Edges: ent.AlertEdges{
					Asset: &ent.Asset{Os: &linuxOS},
					Event: &ent.Event{Raw: []byte(`{"container":{"runtime":"docker","name":"api","uid":"c1"},"process":{"cmd_line":"nsenter -t 1"}}`)},
				},
			}},
			ctx:  "- [10:00:00] severity=5 count=1 rule=r1 container=api(c1) event={}",
			want: []string{"domains/container-escape", "domains/linux-intrusion"},
		},
		{
			name: "windows_4624_from_authoritative_os_and_escaped_raw",
			alerts: []*ent.Alert{{
				Severity: 4,
				Edges: ent.AlertEdges{
					Asset: &ent.Asset{Os: &winOS},
					Event: &ent.Event{Raw: []byte(`{"event_id":4624,"logon_type":3}`)},
				},
			}},
			ctx:  `- [10:00:00] severity=4 count=1 rule=win-logon event={"raw":"{\"event_id\":4624}"}`,
			want: []string{"domains/windows-ad"},
		},
		{
			name: "web_rce_postgres_on_linux",
			alerts: []*ent.Alert{{
				Severity: 5,
				Edges: ent.AlertEdges{
					Asset: &ent.Asset{Os: &linuxOS},
				},
			}},
			ctx:  "- [10:00:00] severity=5 count=1 rule=db-shell event={\"parent\":\"postgres\",\"cmd\":\"/bin/bash -i\"}",
			want: []string{"domains/web-rce", "domains/linux-intrusion"},
		},
		{
			name: "cap_at_two_skills",
			alerts: []*ent.Alert{{
				Severity: 5,
				Edges: ent.AlertEdges{
					Asset: &ent.Asset{Os: &linuxOS},
				},
			}},
			ctx:  "- [10:00:00] severity=5 count=1 container=web(u1) parent=nginx powershell /bin/sh",
			want: []string{"domains/container-escape", "domains/web-rce"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := selectPinnedSkillsForIncident(tc.alerts, tc.ctx)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("selectPinnedSkillsForIncident = %v, want %v", got, tc.want)
			}
		})
	}
}
