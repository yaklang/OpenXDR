package correlate

import (
	"context"
	"encoding/json"
	"strings"

	"openxdr/server/ent"
	"openxdr/server/ent/alert"
	"openxdr/server/ent/incident"
	"openxdr/server/ent/predicate"
	"openxdr/server/internal/connector"
)

// connectorScope 没认出资产的连接器告警的归并范围，由平台入库时写进事件。
// 没有就用告警自己的 ID：库里不会有同值的，各自成单，绝不进全局 unknown 桶
func connectorScope(al *ent.Alert) string {
	var raw struct {
		Metadata struct {
			Scope string `json:"correlation_scope"`
		} `json:"metadata"`
	}
	if al.Edges.Event != nil {
		_ = json.Unmarshal(al.Edges.Event.Raw, &raw)
	}
	if raw.Metadata.Scope == "" {
		return al.ID.String()
	}
	return raw.Metadata.Scope
}

// originRule 规则连同证据来源：「这条规则已经在 incident 里」只在同一来源内成立。
// 连接器先报过同一条情报命中，不能让第一方随后的命中被当成旧证据
func originRule(al *ent.Alert) string {
	if al.IntegrationID == nil {
		return al.RuleID
	}
	return al.RuleID + "@" + al.IntegrationID.String()
}

// sameRule 与 originRule 同一口径的查询条件
func sameRule(al *ent.Alert) predicate.Alert {
	if al.IntegrationID == nil {
		return alert.And(alert.RuleIDEQ(al.RuleID), alert.IntegrationIDIsNil())
	}
	return alert.And(alert.RuleIDEQ(al.RuleID), alert.IntegrationIDEQ(*al.IntegrationID))
}

// connectorNode 连接器检测在图上的节点：有端点画成连接，没有端点画成发现
func connectorNode(evt *ent.Event) (typ, label string) {
	var raw struct {
		Src struct {
			IP string `json:"ip"`
		} `json:"src_endpoint"`
		Dst struct {
			IP string `json:"ip"`
		} `json:"dst_endpoint"`
		Finding struct {
			Title string `json:"title"`
		} `json:"finding_info"`
	}
	_ = json.Unmarshal(evt.Raw, &raw)
	switch {
	case raw.Dst.IP != "":
		return "connection", connLabel(evt)
	case raw.Src.IP != "":
		return "connection", raw.Src.IP
	case raw.Finding.Title != "":
		return "finding", oneLine(raw.Finding.Title)
	default:
		return "finding", "finding"
	}
}

// externalUnplaced 外部产品自己的检测、又没认出资产。这类规则不在规则库里，高危例外会把它兜底算高危，
// 而它没有实体可比，按实体认就成了每来一条都是新证据
func externalUnplaced(al *ent.Alert) bool {
	return al.AssetID == nil && al.IntegrationID != nil && strings.HasPrefix(al.RuleID, connector.RulePrefix)
}

// externalTitle 外部产品自己的检测用它报来的标题；内置规则命中连接器事件的仍用规则标题
func externalTitle(ruleID string) bool {
	return strings.HasPrefix(ruleID, "suricata:") || strings.HasPrefix(ruleID, connector.RulePrefix) || strings.HasPrefix(ruleID, "av:")
}

// oneLine 外部文本压成一行：标题会进通知与研判上下文，换行能伪造出别的段落
func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// siteScope 没认出资产的连接器告警打的是哪个网站，由平台入库时写进事件；认出了资产或没有网站名返回空串。
// 公网扫描一个访客一两次，来源各不相同，按来源归并会让同一网站上的同一条规则每来一个访客就开一起事件，
// 而这类事件没有主机可查，研判也说不出更多
func siteScope(al *ent.Alert) string {
	if al.AssetID != nil || al.IntegrationID == nil || al.Edges.Event == nil {
		return ""
	}
	var raw struct {
		Metadata struct {
			Scope string `json:"site_scope"`
		} `json:"metadata"`
	}
	_ = json.Unmarshal(al.Edges.Event.Raw, &raw)
	return raw.Metadata.Scope
}

// findSiteRecurrence 同一集成、同一规则、同一网站的告警已在未结案 incident 里，且它起始不早于 RecurSpan 就并回去。
// 来源可能是另一个人，所以高危告警不并进 AI 已判良性的 incident；网站名可伪造，乱写的只会各开各的，和不归并时一样
func (e *Engine) findSiteRecurrence(ctx context.Context, al *ent.Alert, high bool) (*ent.Incident, error) {
	scope := siteScope(al)
	if e.RecurSpan <= 0 || scope == "" {
		return nil, errNoRecurrence
	}
	prior, err := e.DB.Alert.Query().
		Where(
			alert.AssetIDIsNil(),
			sameRule(al),
			alert.HasIncidentWith(
				incident.StatusIn("open", "triaged"),
				incident.CreatedAtGTE(al.Ts.Add(-e.RecurSpan)),
			),
			eventText("'metadata'->>'site_scope'", scope),
		).
		Order(ent.Desc(alert.FieldTs)).
		Limit(recurCandidates).
		WithIncident().
		All(ctx)
	if err != nil {
		return nil, err
	}
	for _, p := range prior {
		if inc := p.Edges.Incident; !(high && benign(inc)) {
			return inc, nil
		}
	}
	return nil, errNoRecurrence
}
