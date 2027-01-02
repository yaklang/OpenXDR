package schema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/schema/field"
	"github.com/google/uuid"
)

// TrafficSource 每个资产组至多配置一个只读流量查询适配器。
type TrafficSource struct {
	ent.Schema
}

func (TrafficSource) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Default(newV7),
		field.Time("created_at").Default(time.Now),
		field.Time("updated_at").Default(time.Now).UpdateDefault(time.Now),
		field.String("name").NotEmpty(),
		field.UUID("group_id", uuid.UUID{}).Unique().Immutable(),
		field.String("url").NotEmpty(),
		field.Bytes("secret").Sensitive(),
		field.String("token_hint"),
		field.Text("ca").Default(""),
		field.Bool("enabled").Default(false),
		field.Time("last_success_at").Optional().Nillable(),
		field.Time("last_error_at").Optional().Nillable(),
		field.String("last_error").Default(""),
		field.String("activity_status").Default(""),
		field.Time("activity_checked_at").Optional().Nillable(),
		field.String("activity_error").Default(""),
		field.String("created_by"),
	}
}
