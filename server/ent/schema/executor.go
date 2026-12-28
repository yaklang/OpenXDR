package schema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/schema/field"
	"github.com/google/uuid"
)

// Executor 外部执行器（WAF）：用集成令牌主动来取封锁任务。一个集成、一个资产组都至多对应一个。
// 不存密钥，凭据沿用集成令牌。
type Executor struct{ ent.Schema }

func (Executor) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Default(newV7),
		field.Time("created_at").Default(time.Now),
		field.UUID("integration_id", uuid.UUID{}).Unique().Immutable(),
		field.UUID("group_id", uuid.UUID{}).Unique(),
		// 被保护的主机：落在它上面的告警才会自动提出封锁
		field.UUID("asset_id", uuid.UUID{}),
		// 网站名，只用于显示
		field.String("label").NotEmpty().MaxLen(100),
		field.Bool("enabled").Default(false),
		field.Time("last_seen_at").Optional().Nillable(),
	}
}
