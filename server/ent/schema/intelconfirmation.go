package schema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/google/uuid"
)

// IntelConfirmation 记录一次“确认风险”写入的情报及来源事件，供事件改判误报时撤销。
// 同一事件可确认多个哈希（文件与进程），同一哈希也可被多个事件确认；全部撤销后才删 IOC。
type IntelConfirmation struct {
	ent.Schema
}

func (IntelConfirmation) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Default(newV7),
		field.Time("created_at").Default(time.Now),
		field.UUID("incident_id", uuid.UUID{}),
		field.UUID("intel_id", uuid.UUID{}),
		// 确认来源：用户名或 ai
		field.String("actor"),
	}
}

func (IntelConfirmation) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("incident_id", "intel_id").Unique(),
		index.Fields("intel_id"),
	}
}
