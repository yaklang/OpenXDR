package schema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/google/uuid"
)

// IntelAllow 情报白名单：这些 IP、网段、域名不论哪个情报源、哪次导入列了，都不出情报告警。
// 防的是情报源把共用基础设施（CDN、VPN 出口、合作方）列进去。与抑制一样必须写原因、可设到期、
// 被它挡掉的命中照样计数，看得见挡了多少，不静默。
type IntelAllow struct {
	ent.Schema
}

func (IntelAllow) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Default(newV7),
		field.Time("created_at").Default(time.Now),
		field.String("created_by").Default(""),
		// ip 的 value 是网段（单个地址存成 /32、/128）；domain 连同子域一起放行；hash 精确哈希；fuzzy 为 TLSH 模糊哈希（按相似度放行）
		field.Enum("kind").Values("ip", "domain", "hash", "fuzzy"),
		field.String("value"),
		field.Text("reason"),
		field.Time("expires_at").Optional().Nillable(),
		field.Int("matched_count").Default(0),
		field.Time("last_matched_at").Optional().Nillable(),
	}
}

func (IntelAllow) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("kind", "value").Unique(),
	}
}
