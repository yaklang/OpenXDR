package schema

import (
	"encoding/json"
	"time"

	"entgo.io/ent"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/google/uuid"
)

// VerdictRevision 安全事件 AI 研判结论的版本化演进记录。
// 覆盖首次研判（triage）、新证据重研判（retriage）、告警后异步深度增强（enrichment）
// 与分析师通过 Copilot 纠偏修订（copilot_followup），供前端对比 Diff 与审计溯源。
type VerdictRevision struct {
	ent.Schema
}

func (VerdictRevision) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Default(newV7),
		field.UUID("incident_id", uuid.UUID{}),
		field.Int("revision_no"),
		// triage 首次研判 / retriage 重研判 / enrichment 告警后异步增强 / copilot_followup 人工反馈修订
		field.Enum("source").Values("triage", "retriage", "enrichment", "copilot_followup"),
		field.String("actor").Default(""),
		field.String("solaris_session_id").Default(""),
		field.String("evidence_key").Default(""),
		field.String("verdict").Default(""),
		field.Float("confidence").Default(0),
		field.Text("summary").Default(""),
		field.JSON("verdict_json", json.RawMessage{}),
		field.Text("change_summary").Default(""),
		field.String("downgrade_source").Optional().Nillable(),
		field.Time("created_at").Default(time.Now),
	}
}

func (VerdictRevision) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("incident_id", "revision_no").Unique(),
		index.Fields("incident_id", "created_at"),
	}
}
