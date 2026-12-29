package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/google/uuid"
)

// ProductLink 只登记已有资源。executor_id 与对外接口一致，存执行身份编号。
type ProductLink struct{ ent.Schema }

func (ProductLink) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Default(newV7),
		field.String("product"), field.String("name"), field.UUID("group_id", uuid.UUID{}),
		field.UUID("alert_integration_id", uuid.UUID{}).Optional().Nillable().Unique(),
		field.UUID("executor_id", uuid.UUID{}).Optional().Nillable().Unique(),
		field.UUID("traffic_source_id", uuid.UUID{}).Optional().Nillable().Unique(),
	}
}
func (ProductLink) Indexes() []ent.Index {
	return []ent.Index{index.Fields("group_id", "product").Unique()}
}

// LinkCode 短期授权。头部仅供产品预览，授权范围和重接目标只从这里读。
type LinkCode struct{ ent.Schema }

func (LinkCode) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Default(newV7),
		field.Bytes("digest").Sensitive(), field.String("product"), field.String("name"),
		field.UUID("group_id", uuid.UUID{}), field.Strings("capabilities"),
		field.UUID("asset_id", uuid.UUID{}).Optional().Nillable(),
		field.UUID("link_id", uuid.UUID{}).Optional().Nillable(),
		field.UUID("issuer_id", uuid.UUID{}), field.Time("expires_at"),
		field.Int("attempts").Default(0), field.Time("used_at").Optional().Nillable(),
		field.Time("revoked_at").Optional().Nillable(),
	}
}
func (LinkCode) Indexes() []ent.Index { return []ent.Index{index.Fields("expires_at")} }

// LinkActivity 每项能力保留一天的分钟桶，槽位循环使用，不随请求数增长。
type LinkActivity struct{ ent.Schema }

func (LinkActivity) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Default(newV7), field.UUID("source_id", uuid.UUID{}),
		field.String("capability"), field.Int("slot"), field.Time("last_at"), field.Int64("total"),
	}
}
func (LinkActivity) Indexes() []ent.Index {
	return []ent.Index{index.Fields("source_id", "capability", "slot").Unique()}
}
