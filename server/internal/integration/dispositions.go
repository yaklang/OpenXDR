package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent/incident"
	"openxdr/server/internal/alertscope"
	"openxdr/server/internal/connector"
	"openxdr/server/internal/containment"
)

type disposition struct {
	ID       uuid.UUID      `json:"id"`
	Status   string         `json:"status"`
	Alerted  bool           `json:"alerted"`
	Incident *eventIncident `json:"incident"`
	Block    eventBlock     `json:"block"`
}
type eventIncident struct {
	ID      uuid.UUID `json:"id"`
	Verdict string    `json:"verdict"`
	URL     string    `json:"url,omitempty"`
}
type eventBlock struct {
	State     string            `json:"state"`
	Address   string            `json:"address,omitempty"`
	Point     map[string]string `json:"point,omitempty"`
	Approver  string            `json:"approver,omitempty"`
	StartedAt *time.Time        `json:"startedAt,omitempty"`
	ExpiresAt *time.Time        `json:"expiresAt,omitempty"`
	EndedAt   *time.Time        `json:"endedAt,omitempty"`
	Reason    string            `json:"reason,omitempty"`
	Verify    string            `json:"verify,omitempty"`
	URL       string            `json:"url,omitempty"`
}

func (s *Service) dispositions(w http.ResponseWriter, r *http.Request) {
	p := r.Context().Value(principalKey{}).(principal)
	if len(p.Groups) != 1 {
		Error(w, 403, "forbidden", "须恰好授权一个组")
		return
	}
	var b struct {
		IDs []uuid.UUID `json:"ids"`
	}
	if !actionBody(w, r, &b) {
		return
	}
	if len(b.IDs) < 1 || len(b.IDs) > 200 {
		Error(w, 400, "invalid_argument", "请提供 1 至 200 个编号")
		return
	}
	origin := ""
	if s.PlatformOrigin != nil {
		origin = s.PlatformOrigin(r.Context())
	}
	items, err := s.eventDispositions(r.Context(), p.Integration.ID, p.Groups[0], b.IDs, origin)
	if err != nil {
		Error(w, 503, "unavailable", "暂时无法查询处置")
		return
	}
	JSON(w, 200, map[string]any{"items": items})
}

// 一次批查事件与告警关联。去重后多条事件可指向同一告警，来源地址始终从本次事件取。
// 事件归属核对接入时的身份与组，告警还须满足资产当前归组。
const eventDispositionSQL = `SELECT DISTINCT ON (e.id) e.id,coalesce(e.raw#>>'{src_endpoint,ip}',''),a.id IS NOT NULL,a.incident_id
 FROM events e
 LEFT JOIN connector_event_alerts ca ON ca.event_id=e.id AND ca.ts=e.ts
 LEFT JOIN alerts a ON a.id=ca.alert_id AND a.integration_id=$2 AND a.group_id=$3
 AND (a.asset_id IS NULL OR EXISTS(SELECT 1 FROM assets h WHERE h.id=a.asset_id AND h.group_id=$3))
 WHERE e.id=ANY(string_to_array($1,',')::uuid[]) AND e.source=$4
 AND e.raw#>>'{metadata,observer}'=$2::uuid::text AND e.raw#>>'{metadata,group_id}'=$3::uuid::text
 ORDER BY e.id,a.incident_id IS NULL,a.ts DESC NULLS LAST,a.id`

func (s *Service) eventDispositions(ctx context.Context, source, gid uuid.UUID, ids []uuid.UUID, origin string) ([]disposition, error) {
	keys := make([]string, len(ids))
	for i, id := range ids {
		keys[i] = id.String()
	}
	rows, err := s.DB.QueryContext(ctx, eventDispositionSQL, strings.Join(keys, ","), source, gid, connector.Source)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type record struct {
		address  string
		alerted  bool
		incident *uuid.UUID
	}
	found := map[uuid.UUID]record{}
	var incidents []uuid.UUID
	var addresses []string
	for rows.Next() {
		var id uuid.UUID
		var x record
		if err = rows.Scan(&id, &x.address, &x.alerted, &x.incident); err != nil {
			return nil, err
		}
		if x.incident != nil {
			incidents = append(incidents, *x.incident)
		}
		if ip, err := netip.ParseAddr(x.address); x.alerted && err == nil && ip.Zone() == "" {
			x.address = ip.Unmap().String()
			addresses = append(addresses, x.address)
		} else {
			x.address = ""
		}
		found[id] = x
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	visible := map[uuid.UUID]*eventIncident{}
	if len(incidents) > 0 {
		incs, err := s.DB.Incident.Query().Where(incident.IDIn(incidents...), alertscope.Incident(gid)).Select(incident.FieldID, incident.FieldAiVerdict).All(ctx)
		if err != nil {
			return nil, err
		}
		for _, inc := range incs {
			var v struct {
				Verdict string `json:"verdict"`
			}
			_ = json.Unmarshal(inc.AiVerdict, &v)
			switch v.Verdict {
			case "malicious", "suspicious", "benign":
			default:
				v.Verdict = "pending"
			}
			item := &eventIncident{ID: inc.ID, Verdict: v.Verdict}
			if origin != "" {
				item.URL = origin + "/incidents/" + inc.ID.String()
			}
			visible[inc.ID] = item
		}
	}
	blocks, err := s.addressBlocks(ctx, gid, addresses, origin)
	if err != nil {
		return nil, err
	}
	items := make([]disposition, len(ids))
	for i, id := range ids {
		item := disposition{ID: id, Status: "not_found", Block: eventBlock{State: "none"}}
		if x, ok := found[id]; ok {
			item.Status = "stored"
			item.Alerted = x.alerted
			if x.incident != nil {
				item.Incident = visible[*x.incident]
			}
			if block, ok := blocks[x.address]; ok {
				item.Block = block
			}
		}
		items[i] = item
	}
	return items, nil
}

// 先按组和目标取生效中或最近的一条，再补同组封锁点。不把理由、模型输出、批准人姓名放进响应结构。
const addressBlockSQL = `WITH chosen AS (
 SELECT DISTINCT ON (target) c.* FROM containments c
 WHERE group_id=$1 AND target=ANY(string_to_array($2,',')) AND kind IN ('block_address','block_network')
 ORDER BY target,(state='active') DESC,created_at DESC,id DESC
)
SELECT c.target,c.state,c.kind,c.block_hours,c.decided_by,c.reason,c.verify,cmd.completed_at,c.expires_at,c.ended_at,
 CASE WHEN c.kind='block_address' THEN coalesce(x.label,'')
 WHEN c.block_hours>0 OR c.role='edge' THEN coalesce(g.label,'') ELSE coalesce(h.hostname,'') END,
 c.role='edge'
FROM chosen c LEFT JOIN executors x ON x.id=c.executor_id AND x.group_id=$1
 LEFT JOIN gateways g ON g.asset_id=c.asset_id AND g.group_id=$1
 LEFT JOIN assets h ON h.id=c.asset_id AND h.group_id=$1
 LEFT JOIN commands cmd ON cmd.id=c.command_id AND cmd.asset_id=c.asset_id`

func (s *Service) addressBlocks(ctx context.Context, gid uuid.UUID, addresses []string, origin string) (map[string]eventBlock, error) {
	if len(addresses) == 0 {
		return nil, nil
	}
	rows, err := s.DB.QueryContext(ctx, addressBlockSQL, gid, strings.Join(addresses, ","))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]eventBlock{}
	for rows.Next() {
		var b eventBlock
		var state, kind, reason, label string
		var actor, verify *string
		var hours int
		var edge bool
		if err := rows.Scan(&b.Address, &state, &kind, &hours, &actor, &reason, &verify, &b.StartedAt, &b.ExpiresAt, &b.EndedAt, &label, &edge); err != nil {
			return nil, err
		}
		point := "host"
		if kind == "block_address" {
			point = "waf"
		} else if hours > 0 || edge {
			point = "gateway"
		}
		b.Point = map[string]string{"kind": point, "label": label}
		b.Approver = containment.BlockApprover(actor)
		switch state {
		case "active":
			b.State = "active"
		case "expired", "lifted", "executed":
			b.State = "ended"
		case "proposed", "pending":
			b.State = "proposed"
			b.StartedAt = nil
			if state == "proposed" {
				b.Approver = ""
			}
		default:
			b.State = "refused"
			b.StartedAt = nil
			b.Reason = refusalCode(state, b.Approver, reason)
		}
		for _, at := range []*time.Time{b.StartedAt, b.ExpiresAt, b.EndedAt} {
			if at != nil {
				*at = at.UTC()
			}
		}
		if verify != nil {
			switch *verify {
			case "blocked", "quiet", "answered", "elsewhere", "unknown":
				b.Verify = *verify
			}
		}
		b.URL = containment.AddressURL(origin, b.Address)
		out[b.Address] = b
	}
	return out, rows.Err()
}

func refusalCode(state, actor, reason string) string {
	switch {
	case state == "failed":
		return "failed"
	case state == "held" || strings.Contains(reason, "上限"):
		return "limit"
	case strings.Contains(reason, "已登记的管理通道"):
		return "registered"
	case strings.Contains(reason, "登录地址") || strings.Contains(reason, "成功登录"):
		return "logged_in"
	case strings.Contains(reason, "平台自身地址") || strings.Contains(reason, "自身 IP"):
		return "own_address"
	case state == "declined" && actor == "ai":
		return "ai_declined"
	case state == "declined" && actor == "person":
		return "person_declined"
	default:
		return "other"
	}
}
