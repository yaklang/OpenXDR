//go:build integration

package attemptoutcome_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/alert"
	"openxdr/server/internal/attemptoutcome"
)

type attempt struct {
	ctx   context.Context
	db    *ent.Client
	sql   *sql.DB
	now   time.Time
	old   time.Time
	host  *ent.Asset
	inc   *ent.Incident
	event *ent.Event
}

// failedLogins 八小时前一批没得手的登录，本来该自动结案
func failedLogins(t *testing.T) *attempt {
	ctx, db, sqlDB := openTestDB(t)
	now := time.Now().UTC().Truncate(time.Second)
	old := now.Add(-8 * time.Hour)
	g := db.Group.Create().SetName("edge").SaveX(ctx)
	host := db.Asset.Create().SetHostname("edge-01").SetOs("linux").SetAgentID(uuid.New()).SetGroupID(g.ID).SetLastSeen(now).SaveX(ctx)
	ev := insertAuthEvent(t, ctx, db, host.ID, old, 3002, "agent", "root", map[string]any{
		"activity_id": 1, "status_id": 2, "user": map[string]any{"name": "root"}, "service": map[string]any{"name": "sshd"},
		"src_endpoint": map[string]any{"ip": "203.0.113.91"},
	})
	inc := db.Incident.Create().SetStatus("open").SetCreatedAt(old).SetGraph(json.RawMessage(`{"nodes":[]}`)).SaveX(ctx)
	db.Alert.Create().SetIncidentID(inc.ID).SetAssetID(host.ID).SetEventID(ev.ID).SetTs(old).SetCount(4).SetSeverity(2).SetRuleID(attemptoutcome.RuleLinuxLoginFailure).ExecX(ctx)
	return &attempt{ctx, db, sqlDB, now, old, host, inc, ev}
}

// external 同来源地址的一条连接器告警
func (a *attempt) external(ts time.Time, inc *uuid.UUID) *ent.Alert {
	ev := a.db.Event.Create().SetTs(ts).SetClassUID(4001).SetSource("connector").SetAssetID(a.host.ID).
		SetRaw(json.RawMessage(`{"src_endpoint":{"ip":"203.0.113.91","port":5555}}`)).SaveX(a.ctx)
	al := a.db.Alert.Create().SetTs(ts).SetAssetID(a.host.ID).SetEventID(ev.ID).SetSeverity(4).SetRuleID("ext:a:1").SetIntegrationID(uuid.New()).SetNillableIncidentID(inc).SaveX(a.ctx)
	return a.db.Alert.Query().Where(alert.IDEQ(al.ID)).WithEvent().WithAsset().OnlyX(a.ctx)
}

func (a *attempt) sweep(t *testing.T) string {
	t.Helper()
	if _, err := (&attemptoutcome.Closer{DB: a.db, SQL: a.sql, QuietWindow: 6 * time.Hour}).Sweep(a.ctx, a.now); err != nil {
		t.Fatal(err)
	}
	return a.db.Incident.GetX(a.ctx, a.inc.ID).Status
}

// 别处同来源的连接器告警不改变第一方的核验结论，结案后也不能把它翻出来
func TestConnectorAlertsDoNotSteerAttemptOutcome(t *testing.T) {
	a := failedLogins(t)
	a.external(a.old.Add(5*time.Minute), nil)
	if s := a.sweep(t); s != "closed" {
		t.Fatal("第一方证据完整且没得手，应照常结案", s)
	}
	pending := a.external(a.now.Add(time.Minute), nil)
	tx, err := a.db.Tx(a.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := attemptoutcome.ReopenForPendingAlerts(a.ctx, tx, a.sql, []*ent.Alert{pending}, a.now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if s := tx.Incident.GetX(a.ctx, a.inc.ID).Status; s != "closed" {
		t.Fatal("连接器告警不应重开", s)
	}
}

// 结论看过连接器内容的不自动结案
func TestExternalAttemptIncidentStaysOpen(t *testing.T) {
	a := failedLogins(t)
	a.db.Incident.UpdateOneID(a.inc.ID).SetAiVerdict(json.RawMessage(`{"verdict":"benign","external_evidence":true}`)).ExecX(a.ctx)
	if s := a.sweep(t); s != "open" {
		t.Fatal("不应自动结案", s)
	}
}
