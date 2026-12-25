package schema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/google/uuid"
)

// AVRule 平台下发给扫描节点的自定义检测规则：ClamAV 签名（.ndb/.ldb）或 YARA 规则。
// 扫描节点按版本号轮询拉取，内容为纯文本，编译与校验由节点完成，编译失败不生效。
type AVRule struct {
	ent.Schema
}

func (AVRule) Fields() []ent.Field {
	return []ent.Field{
		field.UUID("id", uuid.UUID{}).Default(newV7),
		field.Time("created_at").Default(time.Now),
		field.Time("updated_at").Default(time.Now).UpdateDefault(time.Now),
		field.Enum("engine").Values("clamav", "yara"),
		field.String("name"),
		field.Int("version").Default(1),
		field.Text("content"),
		field.String("sha256"),
		field.Bool("enabled").Default(true),
		field.String("updated_by").Default(""),
	}
}

func (AVRule) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("engine", "name").Unique(),
	}
}
