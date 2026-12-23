package integration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"entgo.io/ent/dialect/sql"
	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/alert"
	"openxdr/server/ent/event"
	"openxdr/server/internal/connector"
	"openxdr/server/internal/eventbus"
	"openxdr/server/internal/ingest"
)

const (
	// DefaultConnectorEventsPerMinute 连接器默认每节点每集成事件速率上限（条/分钟）。
	DefaultConnectorEventsPerMinute = 30000
	// DefaultConnectorBacklogLimit 队列单分片积压超过该消息数时先 429 拒收连接器事件，保护第一方采集。
	DefaultConnectorBacklogLimit uint64 = 10000
	maxValidationErrorLines             = 50
	lineCodeInvalid                     = "invalid"
	lineCodeTooLarge                    = "too_large"
)

type batchLineErrors struct {
	lines []connector.LineError
}

func (e batchLineErrors) Error() string {
	return fmt.Sprintf("批次包含 %d 行无效事件", len(e.lines))
}

type connectorEventAck struct {
	Line     int      `json:"line"`
	ID       string   `json:"id"`
	Unmapped []string `json:"unmapped"`
}

type connectorEventAlert struct {
	ID         uuid.UUID  `json:"id"`
	RuleID     string     `json:"ruleId"`
	IncidentID *uuid.UUID `json:"incidentId"`
}

type connectorEventStatus struct {
	ID        uuid.UUID             `json:"id"`
	Status    string                `json:"status"`
	Time      time.Time             `json:"time"`
	ClassUID  int                   `json:"classUid"`
	AssetID   *uuid.UUID            `json:"assetId"`
	AssetRole *string               `json:"assetRole"`
	Alerts    []connectorEventAlert `json:"alerts"`
}

// PublishConnectorEvents 把通过校验的连接器事件封装成信封、按 PartitionKey 稳定排序后经 eventbus.PublishBatch 发布。
// 不改写调用方传入的 events 顺序，响应里的行号与原批次保持一致；
// 若队列发布前预检发现单条编码超限，按原始行号升序返回行错误（code=too_large）供 HTTP 返回 400。
func PublishConnectorEvents(ctx context.Context, bus eventbus.Bus, build func(connector.Origin, connector.Event) ingest.Envelope, origin connector.Origin, events []connector.Event) error {
	type indexedEnvelope struct {
		line int
		env  ingest.Envelope
	}
	indexed := make([]indexedEnvelope, len(events))
	for i, e := range events {
		indexed[i] = indexedEnvelope{line: i + 1, env: build(origin, e)}
	}
	slices.SortStableFunc(indexed, func(a, b indexedEnvelope) int {
		return strings.Compare(a.env.PartitionKey, b.env.PartitionKey)
	})
	envelopes := make([]ingest.Envelope, len(indexed))
	for i, item := range indexed {
		envelopes[i] = item.env
	}
	err := eventbus.PublishBatch(ctx, bus, envelopes)
	if err == nil {
		return nil
	}
	var tooLarge *eventbus.PayloadTooLargeError
	if errors.As(err, &tooLarge) && len(tooLarge.Items) > 0 {
		bad := make([]connector.LineError, 0, len(tooLarge.Items))
		for _, item := range tooLarge.Items {
			line := item.Index + 1
			if item.Index >= 0 && item.Index < len(indexed) {
				line = indexed[item.Index].line
			}
			bad = append(bad, connector.LineError{
				Code:    lineCodeTooLarge,
				Line:    line,
				Message: fmt.Sprintf("事件编码后 %d 字节超过队列单条上限 %d 字节", item.Size, tooLarge.Limit),
			})
		}
		slices.SortFunc(bad, func(a, b connector.LineError) int { return a.Line - b.Line })
		return batchLineErrors{lines: bad}
	}
	return err
}

func writeConnectorLineErrors(w http.ResponseWriter, lineErrs []connector.LineError) {
	total := len(lineErrs)
	out := make([]connector.LineError, min(total, maxValidationErrorLines))
	copy(out, lineErrs)
	for i := range out {
		if out[i].Code == "" {
			out[i].Code = lineCodeInvalid
		}
	}
	JSON(w, 400, map[string]any{
		"error": map[string]any{
			"code":      "invalid_argument",
			"message":   fmt.Sprintf("批次包含 %d 行无效事件，整批已拒绝", total),
			"requestId": w.Header().Get("X-Request-ID"),
			"lines":     out,
		},
	})
}

func (s *Service) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func (s *Service) connectorRateLimit() int {
	if s.ConnectorRateLimit != nil {
		if n := s.ConnectorRateLimit(); n > 0 {
			return n
		}
	}
	return DefaultConnectorEventsPerMinute
}

func (s *Service) connectorBacklogLimit() uint64 {
	if s.ConnectorBacklogLimit > 0 {
		return s.ConnectorBacklogLimit
	}
	return DefaultConnectorBacklogLimit
}

// allowEvents 进程内每节点每集成按事件数限流的令牌桶；运行参数变更后立即按新上限生效。
func (s *Service) allowEvents(id uuid.UUID, count int) (bool, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock()
	if s.eventBuckets == nil {
		s.eventBuckets = map[uuid.UUID]bucket{}
	}
	burst := float64(s.connectorRateLimit())
	rate := burst / 60.0
	b, ok := s.eventBuckets[id]
	if !ok {
		b = bucket{tokens: burst, at: now}
	}
	elapsed := max(0.0, now.Sub(b.at).Seconds())
	b.tokens = min(burst, b.tokens+elapsed*rate)
	b.at = now
	need := float64(count)
	allowed := b.tokens >= need
	retryAfter := 0
	if allowed {
		b.tokens -= need
	} else {
		if need > burst {
			retryAfter = 60
		} else {
			retryAfter = min(60, max(1, int(math.Ceil((need-b.tokens)/rate))))
		}
	}
	s.eventBuckets[id] = b
	if len(s.eventBuckets) > 1000 {
		for k, v := range s.eventBuckets {
			if now.Sub(v.at) > time.Minute {
				delete(s.eventBuckets, k)
			}
		}
	}
	return allowed, retryAfter
}

func (s *Service) postEvents(w http.ResponseWriter, r *http.Request) {
	p := r.Context().Value(principalKey{}).(principal)
	if len(p.Groups) != 1 {
		Error(w, 403, "forbidden", "通用事件写入须恰好授权一个组")
		return
	}
	if s.ConnectorEnabled == nil || !s.ConnectorEnabled() {
		Error(w, 503, "not_enabled", "通用事件接入未启用")
		return
	}
	if s.Events == nil {
		Error(w, 503, "unavailable", "通用事件接入暂不可用")
		return
	}
	if s.ConnectorBacklog != nil {
		if pending, ok := s.ConnectorBacklog(); ok && pending > s.connectorBacklogLimit() {
			RateLimitedRequests.WithLabelValues("backpressure").Inc()
			w.Header().Set("Retry-After", "10")
			Error(w, 429, "backpressure", "事件队列积压，请稍后重试")
			return
		}
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, connector.MaxBatchBytes))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			Error(w, 413, "payload_too_large", "请求体超过 1 MiB 上限")
			return
		}
		Error(w, 400, "invalid_argument", "请求体读取失败")
		return
	}
	received := s.clock().UTC()
	parse := s.ParseEvents
	if parse == nil {
		parse = connector.ParseBatch
	}
	events, lineErrs, err := parse(body, received)
	if len(lineErrs) > 0 {
		writeConnectorLineErrors(w, lineErrs)
		return
	}
	if err != nil {
		Error(w, 400, "invalid_argument", err.Error())
		return
	}
	if len(events) == 0 {
		Error(w, 400, "invalid_argument", "批次不能为空")
		return
	}
	if len(events) > connector.MaxBatchEvents {
		Error(w, 400, "invalid_argument", fmt.Sprintf("单批事件数超过 %d 上限", connector.MaxBatchEvents))
		return
	}
	if ok, retryAfter := s.allowEvents(p.Integration.ID, len(events)); !ok {
		RateLimitedRequests.WithLabelValues("events").Inc()
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		Error(w, 429, "rate_limited", "超出连接器事件速率限制")
		return
	}
	origin := connector.Origin{IntegrationID: p.Integration.ID, GroupID: p.Groups[0], Received: received}
	if err := s.Events(r.Context(), origin, events); err != nil {
		var lineErr batchLineErrors
		if errors.As(err, &lineErr) {
			writeConnectorLineErrors(w, lineErr.lines)
			return
		}
		if errors.Is(err, eventbus.ErrPayloadTooLarge) {
			writeConnectorLineErrors(w, []connector.LineError{{Code: lineCodeTooLarge, Line: 1, Message: err.Error()}})
			return
		}
		Error(w, 503, "unavailable", "暂时无法接收，可能已存储部分事件，请保留原始批次原样重发")
		return
	}
	acks := make([]connectorEventAck, len(events))
	for i, ev := range events {
		unmapped := ev.Unmapped
		if unmapped == nil {
			unmapped = []string{}
		}
		acks[i] = connectorEventAck{
			Line:     i + 1,
			ID:       ingest.ConnectorEventID(p.Integration.ID, ev).String(),
			Unmapped: unmapped,
		}
	}
	JSON(w, http.StatusAccepted, map[string]any{"events": acks})
}

func (s *Service) getEvent(w http.ResponseWriter, r *http.Request) {
	p := r.Context().Value(principalKey{}).(principal)
	if len(p.Groups) != 1 {
		Error(w, 403, "forbidden", "通用事件查询须恰好授权一个组")
		return
	}
	eventID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		Error(w, 404, "not_found", "事件不存在")
		return
	}
	ev, err := s.DB.Event.Query().Where(
		event.IDEQ(eventID),
		event.SourceEQ(connector.Source),
		func(sel *sql.Selector) {
			sel.Where(sql.P().Append(func(b *sql.Builder) {
				b.WriteString("raw->'metadata'->>'observer' = ").Arg(p.Integration.ID.String()).
					WriteString(" AND raw->'metadata'->>'group_id' = ").Arg(p.Groups[0].String())
			}))
		},
	).First(r.Context())
	if readError(w, err) {
		return
	}
	var meta struct {
		Metadata struct {
			AssetRole string `json:"asset_role"`
		} `json:"metadata"`
	}
	var assetRole *string
	if json.Unmarshal(ev.Raw, &meta) == nil && meta.Metadata.AssetRole != "" {
		role := meta.Metadata.AssetRole
		assetRole = &role
	}
	alertRows, err := s.DB.Alert.Query().Where(
		alert.IntegrationIDEQ(p.Integration.ID),
		func(sel *sql.Selector) {
			sel.Where(sql.P().Append(func(b *sql.Builder) {
				b.WriteString("(").Ident(sel.C(alert.FieldEventID)).WriteString(" = ").Arg(ev.ID).
					WriteString(" OR EXISTS (SELECT 1 FROM connector_event_alerts cea WHERE cea.event_id = ").Arg(ev.ID).
					WriteString(" AND cea.alert_id = ").Ident(sel.C(alert.FieldID)).WriteString("))")
			}))
		},
	).Order(ent.Asc(alert.FieldTs), ent.Asc(alert.FieldID)).All(r.Context())
	if readError(w, err) {
		return
	}
	alerts := make([]connectorEventAlert, 0, len(alertRows))
	for _, a := range alertRows {
		alerts = append(alerts, connectorEventAlert{
			ID:         a.ID,
			RuleID:     a.RuleID,
			IncidentID: a.IncidentID,
		})
	}
	JSON(w, http.StatusOK, connectorEventStatus{
		ID:        ev.ID,
		Status:    "stored",
		Time:      ev.Ts.UTC(),
		ClassUID:  ev.ClassUID,
		AssetID:   ev.AssetID,
		AssetRole: assetRole,
		Alerts:    alerts,
	})
}
