package eventbus

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go"

	"openxdr/server/internal/ingest"
)

func batchEvent(key string, index int) ingest.Envelope {
	return ingest.Envelope{Version: ingest.EnvelopeVersion, ID: ingest.StableID(key, time.Unix(int64(index), 0).String()), PartitionKey: key, Timestamp: time.Now().UTC(), ClassUID: 1007, Source: "agent", Raw: json.RawMessage(`{}`)}
}

func TestDecodeMessage(t *testing.T) {
	first, second := batchEvent("a", 0), batchEvent("a", 1)
	for _, value := range []any{first, []ingest.Envelope{first, second}} {
		body, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		events, err := decodeMessage(body)
		if err != nil || events[0].ID != first.ID {
			t.Fatalf("兼容解码失败: %v %v", events, err)
		}
	}
	invalid := second
	invalid.Version++
	foreign := second
	foreign.PartitionKey = "b"
	excessive := make([]ingest.Envelope, MaxBatchSize+1)
	for i := range excessive {
		excessive[i] = first
	}
	for _, value := range []any{[]ingest.Envelope{}, []ingest.Envelope{first, invalid}, []ingest.Envelope{first, foreign}, excessive} {
		body, _ := json.Marshal(value)
		if _, err := decodeMessage(body); err == nil {
			t.Fatal("接受了无效批消息")
		}
	}
}

type failPublishJS struct {
	nats.JetStreamContext
	calls int
}

func (f *failPublishJS) PublishMsg(*nats.Msg, ...nats.PubOpt) (*nats.PubAck, error) {
	f.calls++
	return nil, errors.New("不应该触发发布")
}

func TestPublishBatchPreflightPayloadLimit(t *testing.T) {
	small := batchEvent("a", 0)
	big1 := batchEvent("a", 1)
	big1.Raw = json.RawMessage(`{"pad":"` + strings.Repeat("x", 2048) + `"}`)
	big2 := batchEvent("b", 2)
	big2.Raw = json.RawMessage(`{"pad":"` + strings.Repeat("y", 2048) + `"}`)

	js := &failPublishJS{}
	b := &JetStream{
		js:           js,
		shards:       4,
		metrics:      &fakeMetrics{},
		batchSize:    8,
		maxPayloadFn: func() int64 { return 1024 },
	}
	err := b.PublishBatch(context.Background(), []ingest.Envelope{small, big1, small, big2})
	if !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("超限信封应预检返回 ErrPayloadTooLarge，实际: %v", err)
	}
	var pErr *PayloadTooLargeError
	if !errors.As(err, &pErr) || len(pErr.Items) != 2 || pErr.Items[0].Index != 1 || pErr.Items[1].Index != 3 {
		t.Fatalf("应返回全部超限下标 [1,3]: %+v", pErr)
	}
	if js.calls != 0 {
		t.Fatalf("预检失败前不应发布任何消息，实际发布 %d 次", js.calls)
	}
}
