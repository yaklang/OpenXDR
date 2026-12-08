package triage

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/verdictrevision"
)

// RevisionInput 记录一条版本化研判演进快照的入参。
type RevisionInput struct {
	IncidentID       uuid.UUID
	Source           verdictrevision.Source
	Actor            string
	SolarisSessionID string
	EvidenceKey      string
	VerdictJSON      json.RawMessage
	Note             string
	DowngradeSource  string
}

type parsedVerdictMeta struct {
	Verdict       string            `json:"verdict"`
	Confidence    float64           `json:"confidence"`
	Summary       string            `json:"summary"`
	KillChain     []string          `json:"kill_chain"`
	QueryEvidence []json.RawMessage `json:"query_evidence"`
}

// RecordVerdictRevision 在当前事务或客户端中追加一条递增编号的 VerdictRevision，并生成与上一版的变更摘要。
func RecordVerdictRevision(ctx context.Context, client *ent.Client, in RevisionInput) (*ent.VerdictRevision, error) {
	if client == nil || in.IncidentID == uuid.Nil || len(in.VerdictJSON) == 0 {
		return nil, nil
	}
	var cur parsedVerdictMeta
	_ = json.Unmarshal(in.VerdictJSON, &cur)

	prev, err := client.VerdictRevision.Query().
		Where(verdictrevision.IncidentIDEQ(in.IncidentID)).
		Order(ent.Desc(verdictrevision.FieldRevisionNo)).
		First(ctx)
	if err != nil && !ent.IsNotFound(err) {
		return nil, err
	}

	nextNo := 1
	changeSummary := "首次 AI 研判结论"
	if prev != nil {
		nextNo = prev.RevisionNo + 1
		changeSummary = buildRevisionChangeSummary(prev, cur, in.Source, in.Note)
	} else if in.Note != "" {
		changeSummary = in.Note
	}

	create := client.VerdictRevision.Create().
		SetIncidentID(in.IncidentID).
		SetRevisionNo(nextNo).
		SetSource(in.Source).
		SetActor(cmp.Or(strings.TrimSpace(in.Actor), "system")).
		SetSolarisSessionID(in.SolarisSessionID).
		SetEvidenceKey(in.EvidenceKey).
		SetVerdict(cur.Verdict).
		SetConfidence(cur.Confidence).
		SetSummary(cur.Summary).
		SetVerdictJSON(in.VerdictJSON).
		SetChangeSummary(changeSummary).
		SetCreatedAt(time.Now().UTC())
	if strings.TrimSpace(in.DowngradeSource) != "" {
		create.SetDowngradeSource(strings.TrimSpace(in.DowngradeSource))
	}
	return create.Save(ctx)
}

func buildRevisionChangeSummary(prev *ent.VerdictRevision, cur parsedVerdictMeta, source verdictrevision.Source, note string) string {
	var parts []string
	if prev.Verdict != cur.Verdict && cur.Verdict != "" {
		parts = append(parts, fmt.Sprintf("定性 %s → %s", cmp.Or(prev.Verdict, "无"), cur.Verdict))
	}
	if int(prev.Confidence) != int(cur.Confidence) {
		parts = append(parts, fmt.Sprintf("置信度 %.0f → %.0f", prev.Confidence, cur.Confidence))
	}
	var prevMeta parsedVerdictMeta
	_ = json.Unmarshal(prev.VerdictJSON, &prevMeta)
	if deltaEv := len(cur.QueryEvidence) - len(prevMeta.QueryEvidence); deltaEv > 0 {
		parts = append(parts, fmt.Sprintf("新增取证记录 %d 条", deltaEv))
	}
	if deltaKC := len(cur.KillChain) - len(prevMeta.KillChain); deltaKC > 0 {
		parts = append(parts, fmt.Sprintf("补充攻击链 %d 步", deltaKC))
	}
	if strings.TrimSpace(note) != "" {
		parts = append(parts, strings.TrimSpace(note))
	}
	if len(parts) == 0 {
		switch source {
		case verdictrevision.SourceEnrichment:
			return "告警后异步深度增强复核，维持原定性"
		case verdictrevision.SourceCopilotFollowup:
			return "结合分析师反馈复核，更新取证说明"
		case verdictrevision.SourceRetriage:
			return "新证据重研判，维持原定性"
		default:
			return "更新研判结论"
		}
	}
	return strings.Join(parts, "；")
}
