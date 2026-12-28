package correlate

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"entgo.io/ent/dialect/sql"
	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/alert"
	"openxdr/server/ent/incident"
	"openxdr/server/ent/predicate"
	"openxdr/server/internal/connector"
)

// siteHomes 一条外部规则最多比对多少起最近的事件。乱写网站名能开出很多起，超过的比不到，按新建处理
const siteHomes = 5000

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

// siteHome 一起由外部检测开出来的事件：第一条告警的时刻与网站
type siteHome struct {
	ID         uuid.UUID `json:"id"`
	EventID    uuid.UUID `json:"event_id"`
	IncidentID uuid.UUID `json:"incident_id"`
	Ts         time.Time `json:"ts"`
	Site       string    `json:"site"`
}

// sites 一批告警内按网站认复发。每条规则只查一次库，批内新开的随后补上，批次切在哪里都一样
type sites struct {
	e     *Engine
	homes map[string][]siteHome // 规则 → 事件，新的在前
	incs  map[uuid.UUID]*ent.Incident
	seen  map[string]int16 // 事件 + 规则 + 网站 → 批内已有的最高级别
}

func (e *Engine) newSites() *sites {
	return &sites{e: e, homes: map[string][]siteHome{}, incs: map[uuid.UUID]*ent.Incident{}, seen: map[string]int16{}}
}

func siteRule(al *ent.Alert) string { return al.GroupID.String() + "|" + originRule(al) }

// load 只认事件的第一条告警：经来源时间窗并进来的别的网站、别的规则不能再把后来的访客带进去，
// 否则一个来源扫过两个网站就把两边串成一起。告警按时刻升序处理，本批第一条的跨度下界盖得住后面的
func (s *sites) load(ctx context.Context, al *ent.Alert) error {
	key := siteRule(al)
	if _, ok := s.homes[key]; ok {
		return nil
	}
	homes, since := []siteHome{}, al.Ts.Add(-s.e.RecurSpan)
	err := s.e.DB.Alert.Query().
		Where(
			alert.GroupIDEQ(*al.GroupID),
			alert.TsGTE(since),
			alert.AssetIDIsNil(),
			sameRule(al),
			alert.HasIncidentWith(incident.StatusIn("open", "triaged")),
			openers(al, since),
		).
		Order(ent.Desc(alert.FieldTs, alert.FieldID)).
		Limit(siteHomes).
		GroupBy(alert.FieldIncidentID, alert.FieldTs, alert.FieldID, alert.FieldEventID).
		Aggregate(func(q *sql.Selector) string {
			return sql.As(eventTextExpr(q, siteScopePath), "site")
		}).
		Scan(ctx, &homes)
	if err != nil {
		return err
	}
	s.homes[key] = homes
	return nil
}

// openers 事件的第一条告警。先圈出这条规则涉及的事件再各取一条：一起事件里可能堆着上万条，逐条回查更早的会按平方变慢
func openers(al *ent.Alert, since time.Time) predicate.Alert {
	return func(q *sql.Selector) {
		q.Where(sql.P(func(b *sql.Builder) {
			b.WriteString(q.C(alert.FieldID)).
				WriteString(" IN (SELECT DISTINCT ON (o.incident_id) o.id FROM alerts o WHERE o.incident_id IN (SELECT r.incident_id FROM alerts r WHERE r.group_id = ").
				Arg(*al.GroupID).WriteString(" AND r.ts >= ").Arg(since).WriteString(" AND r.rule_id = ").Arg(al.RuleID).
				WriteString(") ORDER BY o.incident_id, o.ts, o.id)")
		}))
	}
}

// find 同一集成、同一规则、同一网站开出来的未结案事件，且本条不早于它的第一条告警、相隔不超过 RecurSpan。
// 来源可能是另一个人，所以高危告警不并进 AI 已判良性的事件。网站名可伪造，乱写的只会各开各的，和不归并时一样
func (s *sites) find(ctx context.Context, al *ent.Alert, scope string, high bool) (*ent.Incident, error) {
	if s.e.RecurSpan <= 0 || scope == "" {
		return nil, errNoRecurrence
	}
	if err := s.load(ctx, al); err != nil {
		return nil, err
	}
	for _, h := range s.homes[siteRule(al)] {
		if h.Site != scope || h.Ts.After(al.Ts) || al.Ts.Sub(h.Ts) > s.e.RecurSpan {
			continue
		}
		inc := s.incs[h.IncidentID]
		if inc == nil {
			var err error
			if inc, err = s.e.DB.Incident.Get(ctx, h.IncidentID); err != nil {
				return nil, err
			}
			s.incs[inc.ID] = inc
		}
		if !(high && benign(inc)) {
			return inc, nil
		}
	}
	return nil, errNoRecurrence
}

// opened 记下本条告警开出来的事件。find 先跑过，这条规则已查过库；没查成的不记，下一条会再查
func (s *sites) opened(al *ent.Alert, scope string, inc *ent.Incident) {
	key := siteRule(al)
	if homes, ok := s.homes[key]; ok {
		s.incs[inc.ID] = inc
		s.homes[key] = append([]siteHome{{IncidentID: inc.ID, Ts: al.Ts, Site: scope}}, homes...)
	}
}

// novel 事件里还没有这条规则在这个网站上同级或更高的告警。外部规则不在规则库里，会被高危例外兜底算高危，
// 而没认出资产就没有实体可比，按实体认则每来一条都是新证据。查不了按没有算，宁可多研判一次
func (s *sites) novel(ctx context.Context, al *ent.Alert, scope string, incID uuid.UUID) bool {
	key := incID.String() + "|" + originRule(al) + "|" + scope
	top, ok := s.seen[key]
	s.seen[key] = max(top, al.Severity)
	if ok && top >= al.Severity {
		return false
	}
	known, err := s.e.DB.Alert.Query().Where(
		alert.IncidentIDEQ(incID), alert.AssetIDIsNil(), sameRule(al), alert.SeverityGTE(al.Severity), eventText(siteScopePath, scope),
	).Exist(ctx)
	return err != nil || !known
}
