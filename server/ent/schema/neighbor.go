package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/google/uuid"
)

// Neighbor 一台主机的邻居表（ARP）里见过的地址与 MAC，agent 随设备清单上报。
// 图谱据此确认未纳管地址上真有设备、认出是哪台；只供展示与研判参考，不用于归属、关联和处置。
type Neighbor struct{ ent.Schema }

func (Neighbor) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Default(newV7),
		// 在哪台主机的邻居表里看到的；不同地点常用同一段内网地址，只在同组主机之间合并
		field.UUID("asset_id", uuid.UUID{}),
		field.String("ip"),
		field.String("mac"),
		field.Time("first_seen"),
		field.Time("last_seen"),
	}
}

func (Neighbor) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("asset_id", "ip", "mac").Unique(),
		index.Fields("last_seen"),
	}
}
