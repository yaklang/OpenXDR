package schema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/google/uuid"
)

// AISessionBinding 实体（事件 / 待办 / 定时任务 / 资产）与持久化 Solaris 会话的绑定注册表。
// 用于：
// 1) 无锁 SessionInspector 轨迹投影（GET /api/incidents/{id}/trace 等）；
// 2) Copilot 三态调度（probe 只读追问 / followup 原地唤醒 / fork_explore 零拷贝分叉）；
// 3) 多节点部署下按 node_id 经 NATS 路由到会话属主节点；
// 4) janitor 按 TTL 与磁盘上限 LRU 清理过期归档会话。
type AISessionBinding struct {
	ent.Schema
}

func (AISessionBinding) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Default(newV7),
		// incident / finding / task_run / asset / copilot
		field.String("entity_kind"),
		field.UUID("entity_id", uuid.UUID{}),
		// 所属资产组（部分无归属告警事件为空，仅全局 admin 可见）
		field.UUID("group_id", uuid.UUID{}).Optional().Nillable(),
		// triage / enrichment / closure_review / task / copilot_explore
		field.String("stage"),
		field.String("solaris_session_id"),
		field.String("node_id").Default(""),
		field.String("evidence_key").Default(""),
		field.String("profile_id").Default(""),
		field.String("model").Default(""),
		// active 运行中 / archived 已归档可查可追问 / pruned 磁盘目录已按 TTL 回收
		field.Enum("status").Values("active", "archived", "pruned").Default("archived"),
		field.Time("created_at").Default(time.Now),
		field.Time("updated_at").Default(time.Now).UpdateDefault(time.Now),
		field.Time("expires_at").Optional().Nillable(),
	}
}

func (AISessionBinding) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("solaris_session_id").Unique(),
		index.Fields("entity_kind", "entity_id", "created_at"),
		index.Fields("status", "expires_at"),
		index.Fields("group_id", "updated_at"),
	}
}
