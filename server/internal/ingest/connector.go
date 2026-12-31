package ingest

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"openxdr/server/internal/connector"
	"openxdr/server/internal/intel"
)

const connectorIntelLimit = 8

// 同级按规则 ID 打破平局，避免 map 遍历顺序影响重投结果。
func topConnectorIntel(hits []intel.Hit) []intel.Hit {
	slices.SortFunc(hits, func(a, b intel.Hit) int {
		return cmp.Or(cmp.Compare(b.Severity, a.Severity), cmp.Compare(a.RuleID, b.RuleID))
	})
	return hits[:connectorIntelLimit]
}

// ConnectorEventID 同一集成逐字重发同一事件得到同一个 ID；时间参与计算，保证同一 ID 必是同一 ts（分区表主键前提）
func ConnectorEventID(integration uuid.UUID, e connector.Event) uuid.UUID {
	return StableID("connector", integration.String(), e.UID, e.Time.UTC().Format(time.RFC3339Nano), hex.EncodeToString(e.Digest[:]))
}

// ConnectorEnvelope 按发起端分片，资产归属留给消费事务。
func ConnectorEnvelope(origin connector.Origin, event connector.Event) Envelope {
	id := ConnectorEventID(origin.IntegrationID, event)
	return connectorEnvelope(id, &origin, event)
}

func connectorEnvelope(id uuid.UUID, origin *connector.Origin, event connector.Event) Envelope {
	key := connectorKey(id, event)
	return Envelope{Version: EnvelopeVersion, ID: id, Source: connector.Source, Connector: origin,
		Timestamp: event.Time, ClassUID: event.ClassUID, ConnTuple: event.ConnTuple, Raw: event.Fields,
		PartitionKey: connector.Source + "|" + origin.IntegrationID.String() + "|" + key}
}

func connectorKey(id uuid.UUID, event connector.Event) string {
	return cmp.Or(event.SrcIP, event.Device.UID, event.Device.IP, event.Device.Hostname, id.String())
}

// ErrInvalid 事件内容不合约定，重投多少次结果都一样
var ErrInvalid = errors.New("事件内容无效")

// connectorHit 只用可信来源和白名单重新构造落库信封，不沿用队列里可能过期的资产信息。
func connectorHit(ctx context.Context, tx *sql.Tx, in Envelope) (Envelope, *intel.Hit, error) {
	o := in.Connector
	event, raw, err := connector.Restore(in.Raw, o.Received)
	if err != nil {
		return Envelope{}, nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if !event.Time.Equal(in.Timestamp) || event.ClassUID != in.ClassUID || event.ConnTuple != in.ConnTuple {
		return Envelope{}, nil, fmt.Errorf("%w: 连接器信封与事件不一致", ErrInvalid)
	}
	key := connectorKey(in.ID, event)
	e := connectorEnvelope(in.ID, o, event)
	meta := raw["metadata"].(map[string]any)
	meta["observer"], meta["group_id"] = o.IntegrationID, o.GroupID
	meta["correlation_scope"] = o.GroupID.String() + "|" + o.IntegrationID.String() + "|" + key
	if len(event.Sites) > 0 {
		// 网站名里可以有逗号，按 JSON 数组写才分得开；同一组网站换个顺序仍算一样
		names, _ := json.Marshal(slices.Sorted(slices.Values(event.Sites)))
		meta["site_scope"] = o.GroupID.String() + "|" + o.IntegrationID.String() + "|" + string(names)
	}
	// 连接日志可在空闲超时后才发送，归属宽限与未来时钟偏差分开处理。
	if o.Received.Sub(event.EndTime) <= 10*time.Minute {
		role, named, err := attribute(ctx, tx, &e, event)
		if err != nil {
			return e, nil, err
		}
		if role != "" {
			meta["asset_role"] = role
			if named {
				meta["asset_by"] = "hostname" // 同一端点上的 IP 没有核实过，不能当成这台资产的地址
			}
			if role == "source" {
				if err := visitor(ctx, tx, &e, event, meta); err != nil {
					return e, nil, err
				}
			}
		}
	}
	e.Raw, err = json.Marshal(raw)
	if err != nil || event.Finding == nil {
		return e, nil, err
	}
	f := event.Finding
	pair := key
	if event.SrcIP != "" || event.DstIP != "" {
		pair = event.SrcIP + ">" + event.DstIP
	}
	// 代理后面两端地址都一样，不同的请求方不能合成一条告警，否则只看得到第一个
	if len(event.Forwarded) > 0 {
		pair += "<" + strings.Join(event.Forwarded, ",")
	}
	// 一台 WAF 护着很多网站，同一来源打的是哪个也要分开
	if len(event.Sites) > 0 {
		pair += "@" + strings.Join(event.Sites, ",")
	}
	// 核对过的访客另算一条：并进核对之前的告警里，就看不出后来的是谁了
	if visitor, _ := meta["visitor_ip"].(string); visitor != "" {
		pair += "~" + visitor
	}
	e.FingerprintSuffix = "|" + pair + "|" + event.ContainerUID
	return e, &intel.Hit{RuleID: connector.RuleID(o.IntegrationID, f.AnalyticUID), Severity: int16(f.Severity), Detail: f.Title}, nil
}

// visitor 网关封锁点自己转发的请求，记下它写的访客地址。只认管理员确认过会覆盖转发头的网关，且告警来自它选定的探针；
// 别处写的转发头谁都能伪造，照旧只作线索
func visitor(ctx context.Context, tx *sql.Tx, e *Envelope, event connector.Event, meta map[string]any) error {
	if event.Proxied == "" || e.AssetID == nil {
		return nil
	}
	var trusted bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM gateways WHERE asset_id = $1 AND group_id = $2 AND enabled AND trust_forwarded
 AND alert_integration_ids @> to_jsonb($3::text))`, *e.AssetID, e.Connector.GroupID, e.Connector.IntegrationID.String()).Scan(&trusted); err != nil {
		return err
	}
	if trusted {
		meta["visitor_ip"] = event.Proxied
	}
	return nil
}

// 同一候选有多台资产时继续下一候选；锁住匹配行直至提交，避免归属期间资产转组。
func attribute(ctx context.Context, tx *sql.Tx, e *Envelope, event connector.Event) (role string, named bool, err error) {
	for _, c := range []struct {
		role, value string
		hostname    bool
	}{
		{"device", event.Device.IP, false}, {"device", event.Device.Hostname, true},
		{"source", event.SrcIP, false}, {"destination", event.DstIP, false},
	} {
		if c.value == "" {
			continue
		}
		var id uuid.UUID
		var os string
		err := tx.QueryRowContext(ctx, `WITH candidates AS (
 SELECT id,COALESCE(os,'') AS os FROM assets
 WHERE group_id=$1 AND retired_at IS NULL
 AND first_seen <= $2 AND (agent_id IS NULL OR last_seen >= $2::timestamptz - interval '5 minutes')
 AND CASE WHEN $3 THEN hostname=$4 ELSE ip_addrs ? $4 END
 LIMIT 2 FOR SHARE
) SELECT id,os FROM candidates WHERE (SELECT count(*) FROM candidates)=1`, e.Connector.GroupID, event.Time, c.hostname, c.value).Scan(&id, &os)
		if err == sql.ErrNoRows {
			continue
		}
		if err != nil {
			return "", false, err
		}
		e.AssetID, e.AssetOS, e.PartitionKey = &id, os, id.String()
		return c.role, c.hostname, nil
	}
	return "", false, nil
}

// 连接器重投不能依赖可关闭、有缓存的归档边界。在批次持有日锁后读一次真实边界。
func connectorBoundary(ctx context.Context, tx *sql.Tx, events []Envelope) (time.Time, error) {
	if !slices.ContainsFunc(events, func(e Envelope) bool { return e.Connector != nil }) {
		return time.Time{}, nil
	}
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT to_regclass('event_archive_chunks') IS NOT NULL`).Scan(&exists); err != nil || !exists {
		return time.Time{}, err
	}
	var latest sql.NullTime
	err := tx.QueryRowContext(ctx, `SELECT max(last_ts) FROM event_archive_chunks`).Scan(&latest)
	return latest.Time, err
}

func linkConnector(ctx context.Context, tx *sql.Tx, e Envelope, alert uuid.UUID) error {
	if e.Connector == nil {
		return nil
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO connector_event_alerts(event_id,alert_id,ts) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`, e.ID, alert, e.Timestamp)
	return err
}
