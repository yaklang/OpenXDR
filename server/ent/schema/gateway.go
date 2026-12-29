package schema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/schema/field"
	"github.com/google/uuid"
)

// Gateway 公网流量入口上的封锁点：由那台主机自己的 agent 封单个公网 IP，后面的网站全都挡住。
// 与外部执行器（Executor）互补：WAF 只管它保护的网站，打别的网站的来源在这里封。
type Gateway struct{ ent.Schema }

func (Gateway) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Default(newV7),
		field.Time("created_at").Default(time.Now),
		field.UUID("group_id", uuid.UUID{}),
		// 装着 agent 的网关主机，同一台只能是一个封锁点
		field.UUID("asset_id", uuid.UUID{}).Unique(),
		field.String("label").NotEmpty().MaxLen(100),
		// 提供证据的全流量探针（集成）。它只看不封，看到的公网来源在这里封
		field.JSON("alert_integration_ids", []uuid.UUID{}).Default([]uuid.UUID{}),
		field.Bool("enabled").Default(false),
		// 由 AI 审计员逐个地址审批，不等人。关着就不会自动提出
		field.Bool("ai_approve").Default(false),
	}
}
