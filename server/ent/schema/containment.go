package schema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/google/uuid"
)

// Containment 自主响应的一次处置决定。执行了的是租约：证据持续就续期，到期自动下发解除；
// 没执行的（被熔断挡住、超出自动处置范围、目标受保护、下发失败）也留一条，决策记录就是这张表。
type Containment struct{ ent.Schema }

func (Containment) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Default(newV7),
		field.Time("created_at").Default(time.Now),
		// 执行处置的资产与它所在的组（组可见性按它判断）
		field.UUID("asset_id", uuid.UUID{}),
		field.UUID("group_id", uuid.UUID{}).Optional().Nillable(),
		// isolate_host / block_network；target 是封锁的地址。block_address 在外部执行器（WAF）上封，由人或 AI 审计员批准
		field.String("kind"),
		field.String("target").Optional(),
		// 结束进程用：target 是进程 GUID，这里是 PID（agent 两个都核对）
		field.Uint32("pid").Default(0),
		// 资产 + 动作 + 目标：同一个键同时只有一条 active，新证据续期它而不是重复下发
		field.String("key"),
		// 触发信号（规则 ID）与告警；来源主机是发起攻击的纳管主机（外部来源时为空）。
		// role 说明这条处置落在哪一方：source 来源 / victim 受害方 / host 失陷主机自身（情报命中）/
		// edge 边界网关（公网来源在入口一并封锁，见 CONTAINMENT_EDGE_HOSTS）
		field.String("signal"),
		field.UUID("alert_id", uuid.UUID{}),
		field.UUID("incident_id", uuid.UUID{}).Optional().Nillable(),
		field.UUID("source_asset_id", uuid.UUID{}).Optional().Nillable(),
		field.Enum("role").Values("source", "victim", "host", "edge"),
		// pending 指令已投递待回执确认 / active 生效中（封锁、隔离主机这类可逆处置的租约）/ expired 到期已解除 /
		// executed 一次性处置已生效（结束进程、隔离文件、锁定账号：自动恢复比不恢复更危险，只能人工恢复）/
		// lifted 人工解除或恢复 / held 熔断挡下 / skipped 不该自动处置 / failed 下发或执行失败 /
		// proposed 研判提出、等组管理员批准（expires_at 是审批截止）/ declined 被驳回或审批超时
		field.Enum("state").Values("pending", "active", "expired", "executed", "lifted", "held", "skipped", "failed", "proposed", "declined"),
		field.Text("reason"),
		field.UUID("command_id", uuid.UUID{}).Optional().Nillable(),
		field.UUID("lift_command_id", uuid.UUID{}).Optional().Nillable(),
		field.Time("expires_at").Optional().Nillable(),
		// 租约到期、人工解除的时间；人工解除的，这之前的证据不再触发同一处置
		field.Time("ended_at").Optional().Nillable(),
		field.String("lifted_by").Optional().Nillable(),
		// 批准或驳回待审批处置的人，AI 审计员记 ai-reviewer
		field.String("decided_by").Optional().Nillable(),
		// 到期时 AI 复核后续期的次数（见 containment.review）
		field.Int("reviews").Default(0),
		// executor_id 仅 block_address：由哪个外部执行器执行。block_hours 是批准后封多少小时，block_address 与网关上由 AI 审批的
		// block_network 有值；大于 0 的到期就解除，新证据不续期，也不请 AI 复核
		field.UUID("executor_id", uuid.UUID{}).Optional().Nillable(),
		field.Int("block_hours").Default(0),
		// 仅 AI 审批的封锁：问过模型几次、最近一次什么时候问的。问之前就记下，出错和换节点都不会漏记
		field.Int("ai_asks").Default(0),
		field.Time("ai_asked_at").Optional().Nillable(),
		// 仅网关上定时的封锁：生效一段时间后回查流量，看它是不是真的挡住了（见 containment/verify.go）。
		// blocked 还在来但没人应答 / quiet 没再出现 / answered 经网关仍有应答 / elsewhere 不经网关仍有应答 / unknown 查不到。
		// verify_note 是仍有应答的地址，或查不到的原因码；verified_at 是最近一次查的时间
		field.Enum("verify").Values("blocked", "quiet", "answered", "elsewhere", "unknown").Optional().Nillable(),
		field.String("verify_note").Optional(),
		field.Time("verified_at").Optional().Nillable(),
		// 没挡住的通知还没发出去：ai_stopped 当时停掉了 AI 审批 / answered 没有停；发出去就清空
		field.String("verify_notice").Optional(),
	}
}

func (Containment) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("key", "state"),
		index.Fields("target", "group_id", "created_at"),
		index.Fields("state", "expires_at"),
		index.Fields("alert_id"),
		index.Fields("created_at"),
	}
}
