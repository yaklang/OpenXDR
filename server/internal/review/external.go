package review

import (
	"encoding/json"
	"fmt"

	"entgo.io/ent/dialect/sql"

	"openxdr/server/ent/alert"
	"openxdr/server/ent/incident"
	"openxdr/server/ent/predicate"
	"openxdr/server/internal/connector"
)

// 第三方连接器的内容由外部产品自报、未经平台核实。检测、得手核验、抑制推导、取证与续租只看第一方；
// 沾了连接器内容的事件不自动结案。口径都在这里，各处不要各写各的。

// External 事件不能自动结案：含连接器告警，或结论得出时模型看过连接器内容
func External() predicate.Incident {
	return incident.Or(incident.HasAlertsWith(alert.IntegrationIDNotNil()), func(s *sql.Selector) {
		s.Where(sql.ExprP(fmt.Sprintf(`COALESCE(%s->>'external_evidence', '') = 'true'`, s.C(incident.FieldAiVerdict))))
	})
}

// ExternalOnly 事件只含连接器告警，没有任何第一方证据
func ExternalOnly() predicate.Incident {
	return incident.And(incident.HasAlertsWith(alert.IntegrationIDNotNil()), incident.Not(incident.HasAlertsWith(alert.IntegrationIDIsNil())))
}

// ExternalVerdict 结论带有平台打的连接器标记（写入见 internal/triage/external.go）
func ExternalVerdict(verdict json.RawMessage) bool {
	var v struct {
		External bool `json:"external_evidence"`
	}
	return json.Unmarshal(verdict, &v) == nil && v.External
}

// OwnHits 一条规则自己的命中：内置规则只认第一方告警，连接器检测（ext: 前缀）本来就只来自连接器。
// 抑制按规则与主机生效，外部提交的事件碰巧命中内置规则时，不能拿来推导、验证或审计对第一方告警的抑制
func OwnHits() predicate.Alert {
	return alert.Or(alert.IntegrationIDIsNil(), alert.RuleIDHasPrefix(connector.RulePrefix))
}
