//go:build integration

package eventbus

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/internal/connector"
	"openxdr/server/internal/ingest"
)

type batchRecorder struct{ batches chan []ingest.Envelope }

func (p *batchRecorder) Process(ctx context.Context, e ingest.Envelope) error {
	return p.ProcessBatch(ctx, []ingest.Envelope{e})
}
func (p *batchRecorder) ProcessBatch(_ context.Context, events []ingest.Envelope) error {
	p.batches <- events
	return nil
}

func TestBatchPublishConsumeBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name  string
		size  int
		large bool
		want  []int
	}{
		{"批消息", 64, false, []int{64, 1}},
		{"兼容发布", 1, false, []int{1, 1}},
		{"字节上限", 64, true, []int{1, 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &batchRecorder{make(chan []ingest.Envelope, 100)}
			bus, err := NewJetStream(isolatedNATS(t), "batch", 1, 1, 16<<20, 0, p, testMetrics{}, tc.size)
			if err != nil {
				t.Fatal(err)
			}
			defer bus.Close()
			n := 2
			if tc.name == "批消息" {
				n = 65
			}
			events := make([]ingest.Envelope, n)
			for i := range events {
				events[i] = batchEvent("host", i)
				if tc.large {
					events[i].Raw = json.RawMessage(`{"payload":"` + strings.Repeat("x", 140<<10) + `"}`)
				}
			}
			if err := bus.PublishBatch(context.Background(), events); err != nil {
				t.Fatal(err)
			}
			offset := 0
			for _, want := range tc.want {
				select {
				case got := <-p.batches:
					if len(got) != want {
						t.Fatalf("批大小 %d 期望 %d", len(got), want)
					}
					for _, e := range got {
						if e.ID != events[offset].ID {
							t.Fatal("批次事件顺序错误")
						}
						offset++
					}
				case <-time.After(5 * time.Second):
					t.Fatal("消费超时")
				}
			}
			if err := bus.PublishBatch(context.Background(), events); err != nil {
				t.Fatal(err)
			}
			select {
			case <-p.batches:
				t.Fatal("同批重投未在队列去重")
			case <-time.After(100 * time.Millisecond):
			}
			info, err := bus.js.ConsumerInfo(streamName, "ingest-00")
			if err != nil || info.Config.MaxAckPending != 1 {
				t.Fatalf("破坏分片串行消费: %v %v", info, err)
			}
		})
	}
}

type retryBatchRecorder struct {
	batchRecorder
	failed atomic.Bool
}

func (p *retryBatchRecorder) ProcessBatch(ctx context.Context, events []ingest.Envelope) error {
	if err := p.batchRecorder.ProcessBatch(ctx, events); err != nil {
		return err
	}
	if !p.failed.Swap(true) {
		return errors.New("模拟批事务回滚")
	}
	return nil
}

func TestBatchRetryAcrossConsumersPreservesOrder(t *testing.T) {
	url := isolatedNATS(t)
	p := &retryBatchRecorder{batchRecorder: batchRecorder{make(chan []ingest.Envelope, 10)}}
	for _, node := range []string{"one", "two"} {
		b, err := NewJetStream(url, node, 1, 1, 16<<20, 0, p, testMetrics{}, 64)
		if err != nil {
			t.Fatal(err)
		}
		defer b.Close()
		if node == "one" {
			continue
		}
		for batch := 0; batch < 2; batch++ {
			events := []ingest.Envelope{batchEvent("host", batch*2), batchEvent("host", batch*2+1)}
			if err := b.PublishBatch(context.Background(), events); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, index := range []int{0, 0, 2} {
		select {
		case got := <-p.batches:
			if len(got) != 2 || got[0].ID != batchEvent("host", index).ID {
				t.Fatalf("失败批次被后续批次越过: %+v", got)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("批消息重投超时")
		}
	}
}

type laneRecorder struct {
	hold      chan struct{}
	connector chan int
	firstP    chan struct{}
}

func (p *laneRecorder) Process(ctx context.Context, e ingest.Envelope) error {
	return p.ProcessBatch(ctx, []ingest.Envelope{e})
}
func (p *laneRecorder) ProcessBatch(_ context.Context, events []ingest.Envelope) error {
	if events[0].Connector == nil {
		p.firstP <- struct{}{}
		return nil
	}
	p.connector <- len(events)
	<-p.hold
	return nil
}

// 连接器积压时第一方照常入库；只有一个分片，走同一条队就必然堵住。
// batchSize=1 时连接器仍按 64 条合并：旧节点不消费这条通道
func TestConnectorLaneDoesNotBlockFirstParty(t *testing.T) {
	p := &laneRecorder{hold: make(chan struct{}), connector: make(chan int, 10), firstP: make(chan struct{}, 1)}
	bus, err := NewJetStream(isolatedNATS(t), "lane", 1, 1, 16<<20, 0, p, testMetrics{}, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer bus.Close()
	defer close(p.hold)
	if !bus.Ready() {
		t.Fatal("通道未全部就绪")
	}
	origin := connector.Origin{IntegrationID: uuid.New(), GroupID: uuid.New(), Received: time.Now().UTC()}
	events := make([]ingest.Envelope, 130)
	for i := range events {
		events[i] = ingest.ConnectorEnvelope(origin, connector.Event{
			Time: origin.Received, ClassUID: connector.ClassNetworkActivity, UID: fmt.Sprint(i),
			SrcIP: fmt.Sprintf("10.0.0.%d", i), Fields: json.RawMessage(`{}`),
		})
	}
	if err := bus.PublishBatch(context.Background(), events); err != nil {
		t.Fatal(err)
	}
	select {
	case n := <-p.connector:
		if n != 64 {
			t.Fatalf("连接器批消息 %d 条，应为 64", n)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("连接器通道没有消费")
	}
	if err := bus.Publish(context.Background(), batchEvent("host", 1)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.firstP:
	case <-time.After(5 * time.Second):
		t.Fatal("第一方事件被连接器积压堵住")
	}
}

type timeoutRecorder struct {
	attempts atomic.Int32
	stored   chan uuid.UUID
}

func (p *timeoutRecorder) ProcessBatch(context.Context, []ingest.Envelope) error {
	p.attempts.Add(1)
	return context.DeadlineExceeded
}

func (p *timeoutRecorder) Process(ctx context.Context, e ingest.Envelope) error {
	if _, ok := ctx.Deadline(); !ok || ctx.Err() != nil {
		return errors.New("单条缺少有效截止时间")
	}
	if p.attempts.Load() == 1 {
		return errors.New("暂时不可用")
	}
	p.stored <- e.ID
	return nil
}

func TestConnectorTimeoutRetry(t *testing.T) {
	p := &timeoutRecorder{stored: make(chan uuid.UUID, 4)}
	b, err := NewJetStream(isolatedNATS(t), "timeout", 1, 1, 16<<20, 0, p, testMetrics{}, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	o := connector.Origin{IntegrationID: uuid.New(), GroupID: uuid.New(), Received: time.Now().UTC()}
	var events []ingest.Envelope
	for _, uid := range []string{"a", "b"} {
		events = append(events, ingest.ConnectorEnvelope(o, connector.Event{Time: o.Received, ClassUID: connector.ClassNetworkActivity, UID: uid, Fields: json.RawMessage(`{}`)}))
	}
	if err := b.PublishBatch(context.Background(), events); err != nil {
		t.Fatal(err)
	}
	for _, e := range events {
		select {
		case id := <-p.stored:
			if id != e.ID {
				t.Fatalf("单条重做顺序错误 %v", id)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("批超时后未逐条重做，批次尝试 %d 次", p.attempts.Load())
		}
	}
}
