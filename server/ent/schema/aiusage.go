package schema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/google/uuid"
)

// AIUsage 平台自己发起的模型调用（事件研判、资产标注）通常一次一行（对账补记按模型聚合，调用数记在 calls），供用量概览。
// AI 助手与定时任务的用量随会话消息落库，不在这里重复记。
type AIUsage struct{ ent.Schema }

func (AIUsage) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Default(newV7),
		field.Time("ts").Default(time.Now),
		// triage / annotate / explain / review / finding_review / closure_review / containment / host_import
		field.String("feature"),
		field.String("model"),
		field.Int("input"),
		field.Int("output"),
		field.Int("cache_read").Default(0),
		field.Int("cache_write").Default(0),
		field.Int("reasoning").Default(0),
		// 本行涵盖的模型调用次数：通常为 1，断流对账补记按模型聚合成一行时为缺口内的调用数；用量概览按它求和
		field.Int("calls").Default(1),
	}
}

func (AIUsage) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("ts"),
	}
}
