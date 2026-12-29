package containment

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	entsql "entgo.io/ent/dialect/sql"
	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/alert"
	entcommand "openxdr/server/ent/command"
	entcontainment "openxdr/server/ent/containment"
	"openxdr/server/ent/incident"
	"openxdr/server/ent/predicate"
	"openxdr/server/internal/audit"
	"openxdr/server/internal/incidentstate"
	"openxdr/server/internal/incidentwork"
)

const intelIPResolutionSource = "intel_ip_block"

func (e *Engine) intelIPLimit() int {
	if e.IntelIPMaxPerHour <= 0 {
		return 10
	}
	return e.IntelIPMaxPerHour
}

// 现有处置记录已经包含信号、目标与审批人，可以直接识别专项处置。
func intelIPBlock() predicate.Containment {
	return entcontainment.And(
		entcontainment.KindEQ("block_network"),
		entcontainment.RoleEQ(entcontainment.RoleHost),
		entcontainment.DecidedByIsNil(),
		func(s *entsql.Selector) {
			s.Where(entsql.P(func(b *entsql.Builder) {
				b.Ident(s.C(entcontainment.FieldSignal)).WriteOp(entsql.OpEQ).
					Arg(intelIPPrefix).WriteString(" || ").Ident(s.C(entcontainment.FieldTarget))
			}))
		},
	)
}

func activeIntelIPBlocks(now time.Time) []predicate.Containment {
	return []predicate.Containment{intelIPBlock(), entcontainment.StateEQ(entcontainment.StateActive),
		entcontainment.CommandIDNotNil(), entcontainment.LiftCommandIDIsNil(), entcontainment.ExpiresAtGT(now)}
}

// 从当前生效的封禁找候选事件。告警可能在回执到达后才被关联，也可能复用同一主机上的现有租约。
func (e *Engine) closeIntelIPIncidents(ctx context.Context) error {
	now := e.now()
	blocks, err := e.DB.Containment.Query().Where(activeIntelIPBlocks(now)...).All(ctx)
	if err != nil || len(blocks) == 0 {
		return err
	}
	matches := make([]predicate.Alert, 0, len(blocks))
	for _, c := range blocks {
		matches = append(matches, alert.And(alert.AssetIDEQ(c.AssetID), alert.RuleIDEQ(c.Signal)))
	}
	ids, err := e.DB.Incident.Query().Where(incident.StatusIn("open", "triaged"),
		incident.HasAlertsWith(alert.Or(matches...)),
		incident.Not(incident.HasAlertsWith(alert.Not(alert.RuleIDHasPrefix(intelIPPrefix))))).IDs(ctx)
	if err != nil {
		return err
	}
	var closeErr error
	for _, id := range ids {
		closeErr = errors.Join(closeErr, e.closeIntelIPIncident(ctx, id, now))
	}
	return closeErr
}

func (e *Engine) closeIntelIPIncident(ctx context.Context, id uuid.UUID, now time.Time) error {
	tx, err := e.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	inc, err := tx.Incident.Get(ctx, id)
	if ent.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if inc.Status != "open" && inc.Status != "triaged" ||
		inc.Work != nil && (inc.Work.ManualLock || inc.Work.ManualOwner != "") {
		return nil
	}
	alerts, err := tx.Alert.Query().Where(alert.IncidentIDEQ(id)).All(ctx)
	if err != nil || len(alerts) == 0 {
		return err
	}
	keys := make(map[string]struct{}, len(alerts))
	for _, a := range alerts {
		ip, err := netip.ParseAddr(strings.TrimPrefix(a.RuleID, intelIPPrefix))
		if err != nil || ip.Zone() != "" || !strings.HasPrefix(a.RuleID, intelIPPrefix) ||
			a.AssetID == nil || a.Healthcheck || a.AutomationID != nil || a.CommandID != nil {
			return nil
		}
		keys[a.AssetID.String()+"|block_network|"+ip.Unmap().String()] = struct{}{}
	}
	blockKeys := make([]string, 0, len(keys))
	for key := range keys {
		blockKeys = append(blockKeys, key)
	}
	blocks, err := tx.Containment.Query().Where(activeIntelIPBlocks(now)...).
		Where(entcontainment.KeyIn(blockKeys...)).All(ctx)
	if err != nil {
		return err
	}
	proofs := make(map[string]string, len(keys))
	for _, c := range blocks {
		cmd, err := tx.Command.Query().Where(entcommand.IDEQ(*c.CommandID),
			entcommand.AssetIDEQ(c.AssetID), entcommand.KindEQ(c.Kind), entcommand.TargetEQ(c.Target),
			entcommand.IssuedByEQ("auto"), entcommand.StatusEQ("succeeded"), entcommand.CompletedAtNotNil()).Only(ctx)
		if ent.IsNotFound(err) {
			continue
		}
		if err != nil {
			return err
		}
		proofs[c.Key] = fmt.Sprintf("%s → %s（指令 %s）", c.AssetID, c.Target, cmd.ID)
	}
	if len(proofs) != len(keys) {
		return nil
	}
	details := make([]string, 0, len(proofs))
	for _, proof := range proofs {
		details = append(details, proof)
	}
	slices.Sort(details)
	resolution := "全部 IP 情报告警对应的本机封禁均已收到 Agent 成功回执：" + strings.Join(details, "；")
	done, err := tx.Incident.UpdateOneID(id).SetStatus("closed").SetResolvedAt(now).
		SetResolvedBy("system").SetResolutionSource(intelIPResolutionSource).SetResolution(resolution).
		ClearClosureProposal().ClearTriageStartedAt().ClearTriageHeartbeatAt().Save(ctx)
	if err != nil {
		return err
	}
	if err := incidentwork.Refresh(ctx, tx.Client(), done, now); err != nil {
		return err
	}
	if err := incidentstate.Record(ctx, tx, id, incidentstate.StatusChanged, incidentstate.Origin{Kind: intelIPResolutionSource}, inc.Status); err != nil {
		return err
	}
	if err := audit.Checked(ctx, tx.AuditLog.Create(), "system", "server", "incident_status", id.String(), "closed "+resolution); err != nil {
		return err
	}
	return tx.Commit()
}
