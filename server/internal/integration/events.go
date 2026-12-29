package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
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
	// DefaultConnectorEventsPerMinute 连接器默认每节点每集成接入额度（单位/分钟）。
	DefaultConnectorEventsPerMinute = 30000
	// DefaultConnectorBacklogLimit 连接器通道积压超过该消息数（每条至多 64 个事件）时 429 拒收，别让积压占满与第一方共用的磁盘。
	DefaultConnectorBacklogLimit uint64 = 1000
	maxValidationErrorLines             = 50
	lineCodeInvalid                     = "invalid"
	lineCodeTooLarge                    = "too_large"
)

type batchLineErrors struct {
	lines []connector.LineError
}

func (e batchLineErrors) Error() string {
	return fmt.Sprintf("the batch has %d invalid lines", len(e.lines))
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

// PublishConnectorEvents 封装成信封后整批发布。
// 发布前先查完整批的编码大小：超过队列单条上限的返回行错误，否则客户端原样重发永远失败。
func PublishConnectorEvents(ctx context.Context, bus eventbus.Bus, build func(connector.Origin, connector.Event) ingest.Envelope, origin connector.Origin, events []connector.Event) error {
	limit, limited := eventbus.EventLimit(bus)
	envelopes := make([]ingest.Envelope, len(events))
	var bad []connector.LineError
	for i, e := range events {
		envelopes[i] = build(origin, e)
		if !limited {
			continue
		}
		body, err := envelopes[i].Marshal()
		if err != nil {
			return err
		}
		if len(body) > limit {
			bad = append(bad, connector.LineError{Code: lineCodeTooLarge, Line: i + 1,
				Message: fmt.Sprintf("the encoded event is %d bytes, over the %d byte limit", len(body), limit)})
		}
	}
	if len(bad) > 0 {
		return batchLineErrors{lines: bad}
	}
	return eventbus.PublishBatch(ctx, bus, envelopes)
}

func writeConnectorLineErrors(w http.ResponseWriter, lineErrs []connector.LineError) {
	out := make([]connector.LineError, min(len(lineErrs), maxValidationErrorLines))
	copy(out, lineErrs)
	for i := range out {
		if out[i].Code == "" {
			out[i].Code = lineCodeInvalid
		}
	}
	JSON(w, 400, map[string]any{
		"error": map[string]any{
			"code":      "invalid_argument",
			"message":   fmt.Sprintf("the batch has invalid events and was rejected as a whole; at most the first %d lines are listed", maxValidationErrorLines),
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

// allowEvents 进程内每节点每集成按行数和字节数限流的令牌桶；运行参数变更后立即按新上限生效。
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
		retryAfter = min(60, max(1, int(math.Ceil((need-b.tokens)/rate))))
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
		Error(w, 403, "forbidden", "writing events requires exactly one authorized group")
		return
	}
	if s.ConnectorEnabled == nil || !s.ConnectorEnabled() {
		Error(w, 503, "not_enabled", "event ingest is not enabled")
		return
	}
	if s.Events == nil {
		Error(w, 503, "unavailable", "event ingest is temporarily unavailable")
		return
	}
	if s.ConnectorBacklog != nil {
		if pending, ok := s.ConnectorBacklog(); ok && pending > s.connectorBacklogLimit() {
			RateLimitedRequests.WithLabelValues("backpressure").Inc()
			w.Header().Set("Retry-After", "10")
			Error(w, 429, "backpressure", "the event queue is backed up, retry later")
			return
		}
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, connector.MaxBatchBytes))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			Error(w, 413, "payload_too_large", "the request body is over the 1 MiB limit")
			return
		}
		Error(w, 400, "invalid_argument", "the request body could not be read")
		return
	}
	// 坏批次也占用解析资源。行数超标时最多按满批扣费，最低配额也能拿到校验错误。
	lines := bytes.Count(bytes.TrimSuffix(body, []byte("\n")), []byte("\n")) + 1
	const unit = 2048
	cost := min(connector.MaxBatchBytes/unit, max(lines, (len(body)+unit-1)/unit))
	if ok, retryAfter := s.allowEvents(p.Integration.ID, cost); !ok {
		RateLimitedRequests.WithLabelValues("events").Inc()
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		Error(w, 429, "rate_limited", "the event rate limit was exceeded")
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
		Error(w, 400, "invalid_argument", "the batch is empty")
		return
	}
	if len(events) > connector.MaxBatchEvents {
		Error(w, 400, "invalid_argument", fmt.Sprintf("the batch has more than %d events", connector.MaxBatchEvents))
		return
	}
	origin := connector.Origin{IntegrationID: p.Integration.ID, GroupID: p.Groups[0], Received: received}
	if err := s.Events(r.Context(), origin, events); err != nil {
		var lineErr batchLineErrors
		if errors.As(err, &lineErr) {
			writeConnectorLineErrors(w, lineErr.lines)
			return
		}
		Error(w, 503, "unavailable", "the batch could not be accepted and some events may already be stored; keep it and resend it unchanged")
		return
	}
	RecordActivity(r.Context(), s.DB, p.Integration.ID, "alerts", len(events))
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
		Error(w, 403, "forbidden", "reading events requires exactly one authorized group")
		return
	}
	eventID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		Error(w, 404, "not_found", "not found")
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
				b.Ident(sel.C(alert.FieldID)).WriteString(" IN (SELECT alert_id FROM connector_event_alerts WHERE event_id = ").Arg(ev.ID).WriteString(")")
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
