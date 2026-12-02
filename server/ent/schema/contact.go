package schema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/google/uuid"
)

// Contact 资产负责人联系人：按组归属，由组管理员维护。
// 一名负责人可关联多台资产，改联系方式只需改一处；删除联系人时资产外键置空。
type Contact struct{ ent.Schema }

func (Contact) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Default(newV7),
		field.UUID("group_id", uuid.UUID{}),
		field.String("name").MaxLen(64),
		field.String("email").MaxLen(128).Optional().Nillable(),
		field.String("phone").MaxLen(32).Optional().Nillable(),
		field.String("org").MaxLen(128).Optional().Nillable(),
		field.Text("note").Optional().Nillable(),
		field.Time("created_at").Default(time.Now).Immutable(),
		field.Time("updated_at").Default(time.Now).UpdateDefault(time.Now),
	}
}

func (Contact) Edges() []ent.Edge {
	return []ent.Edge{
		edge.To("assets", Asset.Type).
			Annotations(entsql.OnDelete(entsql.SetNull)),
	}
}

func (Contact) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("group_id", "name"),
	}
}
