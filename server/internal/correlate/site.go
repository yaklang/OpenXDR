package correlate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"

	"entgo.io/ent/dialect/sql"
	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/alert"
	"openxdr/server/ent/incident"
	"openxdr/server/internal/connector"
)

const siteScopePath = "'metadata'->>'site_scope'"

// siteScope 没认出资产的外部检测打的是哪个网站，由平台入库时写进事件；认出了资产、没有网站名或不是外部产品自己的规则返回空串。
// 公网扫描一个访客一两次，来源各不相同，按来源归并会让同一网站上的同一条规则每来一个访客就开一起事件，
// 而这类事件没有主机可查，研判也说不出更多
func siteScope(al *ent.Alert) string {
	if al.AssetID != nil || al.IntegrationID == nil || al.GroupID == nil || al.Edges.Event == nil ||
		!strings.HasPrefix(al.RuleID, connector.RulePrefix) {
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

// siteKey 开出事件的（规则, 集成, 组, 网站），新建事件时写在 incident 上不再改。网站名可以很长，取摘要才放得进索引
func siteKey(al *ent.Alert, scope string) string {
	sum := sha256.Sum256([]byte(al.GroupID.String() + "|" + originRule(al) + "\x00" + scope))
	return hex.EncodeToString(sum[:])
}

// findSite 同一规则、同一网站开出来的未结案 incident：本条不早于开出它的那条告警、相隔不超过 RecurSpan，有几起取最近的。
// 只认开出它的那条：经来源时间窗并进来的别的网站、别的规则不能再把后来的访客带进去，否则一个来源扫过两个网站就把两边串成一起。
// 来源可能是另一个人，所以高危告警不并进 AI 已判良性的。网站名可伪造，乱写的只会各开各的，和不归并时一样
func (e *Engine) findSite(ctx context.Context, al *ent.Alert, scope string, high bool) (*ent.Incident, error) {
	if e.RecurSpan <= 0 || scope == "" {
		return nil, errNoRecurrence
	}
	q := e.DB.Incident.Query().Where(
		incident.SiteKeyEQ(siteKey(al, scope)),
		incident.SiteTsLTE(al.Ts),
		incident.SiteTsGTE(al.Ts.Add(-e.RecurSpan)),
		incident.StatusIn("open", "triaged"),
	)
	if high {
		q.Where(notBenign())
	}
	return q.Order(incident.BySiteTs(sql.OrderDesc()), incident.ByID(sql.OrderDesc())).First(ctx)
}

// siteNovel incident 里还没有这条规则在这个网站上同级或更高的告警，seen 是批内已有的最高级别。
// 外部规则不在规则库里，会被高危例外兜底算高危，而没认出资产就没有实体可比，按实体认则每来一条都是新证据。
// 查不了按没有算，宁可多研判一次
func (e *Engine) siteNovel(ctx context.Context, al *ent.Alert, scope string, incID uuid.UUID, seen map[string]int16) bool {
	key := incID.String() + siteKey(al, scope)
	top, ok := seen[key]
	seen[key] = max(top, al.Severity)
	if ok && top >= al.Severity {
		return false
	}
	known, err := e.DB.Alert.Query().Where(
		alert.IncidentIDEQ(incID), alert.AssetIDIsNil(), sameRule(al), alert.SeverityGTE(al.Severity), eventText(siteScopePath, scope),
	).Exist(ctx)
	return err != nil || !known
}
