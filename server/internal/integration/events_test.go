package integration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/internal/connector"
	"openxdr/server/internal/ingest"
)

type captureBatchBus struct {
	failAfter int
	sent      []ingest.Envelope
	batches   [][]ingest.Envelope
}

func (b *captureBatchBus) Publish(_ context.Context, e ingest.Envelope) error {
	if b.failAfter > 0 && len(b.sent) >= b.failAfter {
		return errors.New("queue down")
	}
	b.sent = append(b.sent, e)
	return nil
}

func (b *captureBatchBus) BatchSize() int { return 16 }

func (b *captureBatchBus) PublishBatch(_ context.Context, events []ingest.Envelope) error {
	cp := append([]ingest.Envelope(nil), events...)
	b.batches = append(b.batches, cp)
	for _, e := range events {
		if b.failAfter > 0 && len(b.sent) >= b.failAfter {
			return errors.New("partial publish failed")
		}
		b.sent = append(b.sent, e)
	}
	return nil
}

func (b *captureBatchBus) Ready() bool  { return true }
func (b *captureBatchBus) Close() error { return nil }

func fakeEvent(uid, srcIP string, now time.Time, unmapped ...string) connector.Event {
	raw := []byte(fmt.Sprintf(`{"uid":%q,"src":%q}`, uid, srcIP))
	return connector.Event{
		UID:      uid,
		ClassUID: connector.ClassNetworkActivity,
		Time:     now,
		EndTime:  now,
		SrcIP:    srcIP,
		DstIP:    "198.51.100.1",
		Fields:   raw,
		Unmapped: unmapped,
		Digest:   sha256.Sum256(raw),
	}
}

func callPostEvents(s *Service, id, group uuid.UUID, body []byte) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/api/integration/v1/events", bytes.NewReader(body))
	r = r.WithContext(context.WithValue(r.Context(), principalKey{}, principal{
		Integration: &ent.Integration{ID: id, Scopes: []string{"events:write"}},
		Groups:      []uuid.UUID{group},
	}))
	w := httptest.NewRecorder()
	w.Header().Set("X-Request-ID", "req-test")
	s.postEvents(w, r)
	return w
}

func TestConnectorEventsSwitchValidationRateAndBacklog(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	enabled := false
	ratePerMin := 512
	backlog := uint64(0)
	hasQueue := true
	published := 0

	s := &Service{
		ConnectorEnabled:   func() bool { return enabled },
		ConnectorRateLimit: func() int { return ratePerMin },
		ConnectorBacklog:   func() (uint64, bool) { return backlog, hasQueue },
		now:                func() time.Time { return now },
		ParseEvents: func(body []byte, received time.Time) ([]connector.Event, []connector.LineError, error) {
			lines := strings.Split(strings.TrimSuffix(string(body), "\n"), "\n")
			var evs []connector.Event
			var bad []connector.LineError
			for i, l := range lines {
				if strings.HasPrefix(l, "expired") {
					bad = append(bad, connector.LineError{Code: "expired", Line: i + 1, Field: "time", Message: "事件超过 7 天"})
					continue
				}
				if strings.HasPrefix(l, "bad") {
					bad = append(bad, connector.LineError{Code: "invalid", Line: i + 1, Field: "class_uid", Message: "无效类别"})
					continue
				}
				evs = append(evs, fakeEvent(fmt.Sprintf("u-%s-%d", l, i+1), "10.0.0.1", received))
			}
			if len(bad) > 0 {
				return nil, bad, nil
			}
			return evs, nil, nil
		},
		Events: func(_ context.Context, _ connector.Origin, batch []connector.Event) error {
			published += len(batch)
			return nil
		},
	}

	id, otherID, group := uuid.New(), uuid.New(), uuid.New()

	// 1. 默认关闭返回 503 not_enabled
	w := callPostEvents(s, id, group, []byte("ok1\n"))
	if w.Code != 503 || !strings.Contains(w.Body.String(), `"not_enabled"`) {
		t.Fatalf("未启用应返回 503 not_enabled: %d %s", w.Code, w.Body.String())
	}

	// 2. 开启后立刻生效；但超 1 MiB 返回 413
	enabled = true
	w = callPostEvents(s, id, group, bytes.Repeat([]byte("a"), connector.MaxBatchBytes+1))
	if w.Code != 413 || !strings.Contains(w.Body.String(), `"payload_too_large"`) {
		t.Fatalf("超过 1 MiB 应返回 413: %d %s", w.Code, w.Body.String())
	}

	// 3. 坏行：整批 400 且一条不发；透出 code 且超过 50 个坏行截断到 50
	var manyBad strings.Builder
	manyBad.WriteString("ok1\nexpired-0\n")
	for i := range 60 {
		fmt.Fprintf(&manyBad, "bad-%d\n", i)
	}
	w = callPostEvents(s, id, group, []byte(manyBad.String()))
	if w.Code != 400 || published != 0 {
		t.Fatalf("含坏行应 400 且一条不发: code=%d published=%d body=%s", w.Code, published, w.Body.String())
	}
	var errResp struct {
		Error struct {
			Code  string                `json:"code"`
			Lines []connector.LineError `json:"lines"`
		} `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &errResp); err != nil {
		t.Fatal(err)
	}
	if errResp.Error.Code != "invalid_argument" || len(errResp.Error.Lines) != 50 ||
		errResp.Error.Lines[0].Line != 2 || errResp.Error.Lines[0].Code != "expired" ||
		errResp.Error.Lines[1].Line != 3 || errResp.Error.Lines[1].Code != "invalid" {
		t.Fatalf("坏行列表异常: %+v", errResp.Error)
	}

	// 4. 队列积压超阈值 -> 429 带 Retry-After 且不发；单机无队列(hasQueue=false)不触发
	ratePerMin = 5
	backlog = DefaultConnectorBacklogLimit + 1
	w = callPostEvents(s, id, group, []byte("ok1\n"))
	if w.Code != 429 || w.Header().Get("Retry-After") == "" || !strings.Contains(w.Body.String(), `"backpressure"`) || published != 0 {
		t.Fatalf("积压应 429 背压: code=%d retry=%q body=%s", w.Code, w.Header().Get("Retry-After"), w.Body.String())
	}
	hasQueue = false
	w = callPostEvents(s, id, group, []byte("ok1\n"))
	if w.Code != 202 || published != 1 {
		t.Fatalf("无队列不应触发背压: code=%d published=%d", w.Code, published)
	}
	hasQueue, backlog = true, 0

	// 5. 小批按行数限流（ratePerMin=5，已消耗 1，剩余 4）：3 条通过，再 2 条被拒，1 条通过；另一个集成独立配额
	w = callPostEvents(s, id, group, []byte("a\nb\nc\n"))
	if w.Code != 202 || published != 4 {
		t.Fatalf("额度内 3 条应 202: code=%d published=%d", w.Code, published)
	}
	w = callPostEvents(s, id, group, []byte("d\ne\n"))
	if w.Code != 429 || w.Header().Get("Retry-After") == "" || !strings.Contains(w.Body.String(), `"rate_limited"`) || published != 4 {
		t.Fatalf("超出事件限流应 429: code=%d retry=%q body=%s", w.Code, w.Header().Get("Retry-After"), w.Body.String())
	}
	w = callPostEvents(s, id, group, []byte("f\n"))
	if w.Code != 202 || published != 5 {
		t.Fatalf("剩余 1 条应 202: code=%d published=%d", w.Code, published)
	}
	// 另一集成不受影响
	w = callPostEvents(s, otherID, group, []byte("x\ny\nz\n"))
	if w.Code != 202 {
		t.Fatalf("不同集成应独立限流: code=%d", w.Code)
	}
	// 推进时钟 36 秒（补充 3 条）后可通过 3 条
	now = now.Add(36 * time.Second)
	w = callPostEvents(s, id, group, []byte("g\nh\ni\n"))
	if w.Code != 202 {
		t.Fatalf("补水后应 202: code=%d %s", w.Code, w.Body.String())
	}
	// 动态调高运行参数速率立刻生效
	ratePerMin = 100
	now = now.Add(60 * time.Second)
	w = callPostEvents(s, id, group, []byte(strings.Repeat("k\n", 20)))
	if w.Code != 202 {
		t.Fatalf("提高限速后应立即生效: code=%d %s", w.Code, w.Body.String())
	}

	// 6. 单条编码超过队列上限返回 400 + error.lines(code=too_large)（不回 413；413 仅用于整批超 1 MiB），
	// 且行号是原始的 1-based 行号。
	overBus := &oversizedBatchBus{limit: 1024}
	s.ParseEvents = func([]byte, time.Time) ([]connector.Event, []connector.LineError, error) {
		e1 := fakeEvent("small-z", "10.0.0.9", now)
		e2 := fakeEvent("big-b", "10.0.0.5", now)
		e2.Fields = []byte(`{"pad":"` + strings.Repeat("x", 1500) + `"}`)
		e3 := fakeEvent("small-a", "10.0.0.1", now)
		e4 := fakeEvent("big-a", "10.0.0.1", now)
		e4.Fields = []byte(`{"pad":"` + strings.Repeat("y", 1600) + `"}`)
		return []connector.Event{e1, e2, e3, e4}, nil, nil
	}
	s.Events = func(ctx context.Context, origin connector.Origin, batch []connector.Event) error {
		return PublishConnectorEvents(ctx, overBus, ingest.ConnectorEnvelope, origin, batch)
	}
	w = callPostEvents(s, id, group, []byte("big\n"))
	if w.Code != 400 {
		t.Fatalf("单条编码超队列上限应返回 400 而非 413/503: %d %s", w.Code, w.Body.String())
	}
	var tooLargeResp struct {
		Error struct {
			Code  string                `json:"code"`
			Lines []connector.LineError `json:"lines"`
		} `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &tooLargeResp); err != nil {
		t.Fatal(err)
	}
	if tooLargeResp.Error.Code != "invalid_argument" || len(tooLargeResp.Error.Lines) != 2 ||
		tooLargeResp.Error.Lines[0].Line != 2 || tooLargeResp.Error.Lines[0].Code != "too_large" ||
		tooLargeResp.Error.Lines[1].Line != 4 || tooLargeResp.Error.Lines[1].Code != "too_large" {
		t.Fatalf("超限行号或 code 错误: %+v", tooLargeResp.Error)
	}
}

type oversizedBatchBus struct {
	limit int
}

func (b *oversizedBatchBus) Publish(context.Context, ingest.Envelope) error { return nil }
func (b *oversizedBatchBus) EventLimit() int                                { return b.limit }
func (b *oversizedBatchBus) Ready() bool                                    { return true }
func (b *oversizedBatchBus) Close() error                                   { return nil }

func TestPublishConnectorEventsReplay(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 30, 0, 0, time.UTC)
	id, group := uuid.New(), uuid.New()
	bus := &captureBatchBus{failAfter: 2}

	makeBatch := func() []connector.Event {
		return []connector.Event{
			fakeEvent("e1", "10.0.0.2", now, "extra.a"),
			fakeEvent("e2", "10.0.0.1", now),
			fakeEvent("e3", "10.0.0.2", now, "extra.b"),
			fakeEvent("e4", "10.0.0.1", now),
		}
	}
	s := &Service{
		ConnectorEnabled: func() bool { return true },
		now:              func() time.Time { return now },
		ParseEvents: func([]byte, time.Time) ([]connector.Event, []connector.LineError, error) {
			return makeBatch(), nil, nil
		},
		Events: func(ctx context.Context, origin connector.Origin, batch []connector.Event) error {
			return PublishConnectorEvents(ctx, bus, ingest.ConnectorEnvelope, origin, batch)
		},
	}

	// 1. 首次中途发布失败 -> 503，已发出一部分
	w := callPostEvents(s, id, group, []byte("payload"))
	if w.Code != 503 || !strings.Contains(w.Body.String(), `"unavailable"`) {
		t.Fatalf("中途失败应 503: %d %s", w.Code, w.Body.String())
	}
	if len(bus.sent) != 2 {
		t.Fatalf("应已发出前 2 条后失败，实际 %d", len(bus.sent))
	}

	// 2. 故障恢复后原样重发 -> 202，返回按原行号 1..4 且 ID 稳定一致
	bus.failAfter = 0
	bus.sent = nil
	bus.batches = nil
	w = callPostEvents(s, id, group, []byte("payload"))
	if w.Code != 202 {
		t.Fatalf("重发应 202: %d %s", w.Code, w.Body.String())
	}
	if len(bus.batches) != 1 || len(bus.batches[0]) != 4 {
		t.Fatalf("应整批调用 PublishBatch: %d", len(bus.batches))
	}
	orig := makeBatch()
	// 验证 HTTP 202 返回仍按原行号 1..4
	var resp struct {
		Events []connectorEventAck `json:"events"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Events) != 4 {
		t.Fatalf("应返回 4 条确认: %+v", resp.Events)
	}
	for i, ev := range orig {
		ack := resp.Events[i]
		if ack.Line != i+1 || ack.ID != ingest.ConnectorEventID(id, ev).String() {
			t.Fatalf("第 %d 行确认不符: %+v", i+1, ack)
		}
		if ack.Unmapped == nil {
			t.Fatalf("第 %d 行 unmapped 不应为 nil", i+1)
		}
	}
	if len(resp.Events[0].Unmapped) != 1 || resp.Events[0].Unmapped[0] != "extra.a" || len(resp.Events[1].Unmapped) != 0 {
		t.Fatalf("unmapped 内容不符: %+v", resp.Events)
	}
}

func TestConnectorRateBeforeParsing(t *testing.T) {
	for _, c := range []struct {
		body string
		cost int
	}{
		{"bad\nbad\nbad\n", 3}, {strings.Repeat("a", 2049), 2}, {strings.Repeat("a", connector.MaxBatchBytes), 512}, {strings.Repeat("\n", 600), 512},
	} {
		calls := 0
		s := &Service{
			ConnectorEnabled:   func() bool { return true },
			ConnectorRateLimit: func() int { return 512 },
			now:                func() time.Time { return time.Unix(1, 0) },
			Events:             func(context.Context, connector.Origin, []connector.Event) error { return nil },
			ParseEvents: func([]byte, time.Time) ([]connector.Event, []connector.LineError, error) {
				calls++
				return nil, nil, errors.New("无效批次")
			},
		}
		id, group := uuid.New(), uuid.New()
		w := callPostEvents(s, id, group, []byte(c.body))
		if w.Code != 400 || s.eventBuckets[id].tokens != float64(512-c.cost) {
			t.Errorf("%d 字节应扣 %d，得到 %d %+v", len(c.body), c.cost, w.Code, s.eventBuckets[id])
		}
		w = callPostEvents(s, id, group, bytes.Repeat([]byte("x"), connector.MaxBatchBytes))
		if w.Code != 429 || calls != 1 {
			t.Errorf("额度不足仍解析 %d 次，状态 %d", calls, w.Code)
		}
	}
}
