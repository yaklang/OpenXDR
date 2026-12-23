//go:build integration

package notify

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/internal/testdb"
)

type alertSpec struct {
	rule, detail string
	severity     int16
	integration  *uuid.UUID
}

func connectorMessage(t *testing.T, n *Notifier, title string, alerts ...alertSpec) Message {
	t.Helper()
	inc := n.DB.Incident.Create().SetStatus("open").SetTitle(title).SetGraph(json.RawMessage(`{}`)).SaveX(t.Context())
	for _, a := range alerts {
		n.DB.Alert.Create().SetTs(time.Now()).SetRuleID(a.rule).SetDetail(a.detail).SetSeverity(a.severity).SetIncidentID(inc.ID).
			SetNillableIntegrationID(a.integration).ExecX(t.Context())
	}
	m, err := n.message(t.Context(), inc, "")
	if err != nil {
		t.Fatal(err)
	}
	return m
}

type ruleNames map[string]string

func (r ruleNames) TitleOf(id string) string { return r[id] }
func (ruleNames) AuthorOf(string) string     { return "" }

func bursting(db *ent.Client) *Notifier { return &Notifier{DB: db, bursts: map[string]*burst{}} }

// 一个集成只有一个窗口，换多少标题都合并；外部标题与内置规则同名也压不住第一方通知
func TestConnectorBurstKey(t *testing.T) {
	ctx, db := testdb.New(t)
	owner := db.User.Create().SetUsername("alice").SetPasswordHash("x").SetRole("admin").SaveX(ctx)
	in := db.Integration.Create().SetName("外部产品").SetPurpose("p").SetOwnerID(owner.ID).SetScopes([]string{}).SaveX(ctx)
	n, now := bursting(db), time.Now()
	external := func(title string) alertSpec {
		return alertSpec{"ext:" + in.ID.String() + ":" + title, title, 4, &in.ID}
	}
	n.opened(connectorMessage(t, n, "暴力破解 @ web", external("暴力破解")), now)
	if m := connectorMessage(t, n, "另一个标题 @ web", external("另一个标题")); !n.hold(m, now) {
		t.Error("同一集成换个标题也应合并")
	}
	if m := connectorMessage(t, n, "暴力破解 @ db", alertSpec{"brute", "", 4, nil}); n.hold(m, now) {
		t.Error("外部标题与内置规则同名，不应压住第一方通知")
	}
	if m := connectorMessage(t, n, "暴力破解 @ db", external("暴力破解"), alertSpec{"own-rule", "", 3, nil}); n.hold(m, now) {
		t.Error("混合事件不应进连接器的窗口")
	}
	// 合并键就是汇总标题：有规则名用规则名，不把规则 ID 推给人看
	n.Rules = ruleNames{"own-rule": "第一方规则"}
	if m := connectorMessage(t, n, "暴力破解 @ db", external("暴力破解"), alertSpec{"own-rule", "", 3, nil}); m.key() != "第一方规则" {
		t.Errorf("混合事件应按第一方规则名合并：%q", m.key())
	}
	// 连接器流量碰上更高级的内置规则，标题随之变成那条规则：仍按第一方规则合并，不压住它在别处的通知
	if m := connectorMessage(t, n, "高危规则 @ db", alertSpec{"high", "", 5, &in.ID}, alertSpec{"own-rule", "", 3, nil}); m.key() != "第一方规则" {
		t.Errorf("标题被连接器抬走时不应占用那条规则的窗口：%q", m.key())
	}
	for key := range n.bursts {
		if strings.Contains(key, "暴力破解") || !strings.Contains(key, "外部产品") {
			t.Errorf("合并键不应含外部标题：%q", key)
		}
	}
}

// 合并表有上限，攒着消息的不淘汰
func TestBurstTableIsBounded(t *testing.T) {
	n, now := bursting(nil), time.Now()
	n.opened(Message{Title: "攒着的 @ a"}, now.Add(-time.Minute))
	n.hold(Message{IncidentID: "1", Title: "攒着的 @ b"}, now)
	for i := range 1000 {
		n.opened(Message{Title: fmt.Sprintf("规则 %d @ a", i)}, now)
	}
	if len(n.bursts) > 200 || n.bursts["攒着的"] == nil || len(n.bursts["攒着的"].Held) != 1 {
		t.Fatalf("应有上限且保留攒下的消息：%d", len(n.bursts))
	}
}
