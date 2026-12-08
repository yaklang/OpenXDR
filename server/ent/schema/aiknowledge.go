package schema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/google/uuid"
)

// AIPolicy L1' 组织防御策略（defense-scope.md）：定义核心资产优先级、已知噪声排除口径与升级偏好。
// 仅管理员可写（落审计），支持全局默认（scope_key="global"）与资产组补充（scope_key="group:<uuid>"）。
type AIPolicy struct {
	ent.Schema
}

func (AIPolicy) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Default(newV7),
		field.String("scope_key"),
		field.UUID("group_id", uuid.UUID{}).Optional().Nillable(),
		field.String("title").Default("组织防御策略"),
		field.Text("content").Default(""),
		field.Int("version").Default(1),
		field.String("updated_by").Default("system"),
		field.Time("created_at").Default(time.Now),
		field.Time("updated_at").Default(time.Now).UpdateDefault(time.Now),
	}
}

func (AIPolicy) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("scope_key").Unique(),
		index.Fields("group_id"),
	}
}

// AISkill L2/L3 按需发现安全排查 Skill 包（PostgreSQL 真相源，节点热同步物化到 Solaris SkillLoader 目录）。
type AISkill struct {
	ent.Schema
}

func (AISkill) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Default(newV7),
		field.String("skill_id"),
		field.String("name"),
		field.String("description").Default(""),
		field.String("when_to_use").Default(""),
		field.Text("markdown"),
		field.Bool("builtin").Default(false),
		field.Bool("enabled").Default(true),
		field.Int("version").Default(1),
		field.String("updated_by").Default("system"),
		field.Time("created_at").Default(time.Now),
		field.Time("updated_at").Default(time.Now).UpdateDefault(time.Now),
	}
}

func (AISkill) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("skill_id").Unique(),
		index.Fields("enabled", "updated_at"),
	}
}
