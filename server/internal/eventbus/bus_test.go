package eventbus

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nats-io/nats.go"

	"openxdr/server/internal/ingest"
)

func TestNotStoredOnlyProvenRejections(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{nats.ErrNoStreamResponse, true},
		{fmt.Errorf("包装: %w", nats.ErrNoResponders), true},
		{&nats.APIError{Code: 503, Description: "raft: not leader"}, true},
		{&nats.APIError{Code: 500, ErrorCode: 10009, Description: "JetStream cluster can not handle request"}, true},
		{nats.ErrTimeout, false},
		{context.DeadlineExceeded, false},
		{&nats.APIError{Code: 503, Description: "raft: write error"}, false},
		{&nats.APIError{Code: 503, ErrorCode: 10077, Description: "maximum messages exceeded"}, false},
		{nats.ErrInvalidJSAck, false},
	} {
		if got := notStored(tc.err); got != tc.want {
			t.Errorf("notStored(%v) = %t，期望 %t", tc.err, got, tc.want)
		}
	}
}

func TestShardStableAndBounded(t *testing.T) {
	for _, key := range []string{"asset-a", "asset-b", "10.0.0.1"} {
		a := shardOf(key, 32)
		b := shardOf(key, 32)
		if a != b || a < 0 || a >= 32 {
			t.Fatalf("分片异常 key=%q a=%d b=%d", key, a, b)
		}
	}
}

func TestQueueRejectsLossyLimits(t *testing.T) {
	for _, tc := range []struct {
		bytes int64
		age   time.Duration
		want  string
	}{{0, 0, "QUEUE_MAX_BYTES_GB"}, {-1, 0, "QUEUE_MAX_BYTES_GB"}, {1024, time.Hour, "QUEUE_MAX_AGE_HOURS"}, {1024, -time.Second, "QUEUE_MAX_AGE_HOURS"}} {
		_, err := NewJetStream("nats://127.0.0.1:1", "test", 1, 1, tc.bytes, tc.age, nil, nil, 1)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("未拒绝丢失配置: %v", err)
		}
	}
}

// badProcessor 指定的事件报给定错误，其余正常入库
type badProcessor struct {
	bad  map[string]error
	done []string
}

func (p *badProcessor) Process(_ context.Context, e ingest.Envelope) error {
	if err := p.bad[e.Source]; err != nil {
		return err
	}
	p.done = append(p.done, e.Source)
	return nil
}

// 坏数据（SQLSTATE 22 类）重投也没用：逐条重做，好的入库、坏的丢弃；库不可用之类照旧整条重投
func TestDropPoison(t *testing.T) {
	nul := fmt.Errorf("插入事件: %w", &pgconn.PgError{Code: "22P05", Message: "unsupported Unicode escape sequence"})
	down := fmt.Errorf("插入事件: %w", &pgconn.PgError{Code: "57P01", Message: "terminating connection"})
	if !poison(nul) || poison(down) || poison(context.DeadlineExceeded) || poison(nil) {
		t.Fatal("只有数据错误算坏数据")
	}
	events := []ingest.Envelope{env("a"), env("bad"), env("c")}
	p := &badProcessor{bad: map[string]error{"bad": nul}}
	if err := dropPoison(context.Background(), p, events, &fakeMetrics{}); err != nil || strings.Join(p.done, ",") != "a,c" {
		t.Fatalf("坏的丢弃、好的入库：%v %v", err, p.done)
	}
	p = &badProcessor{bad: map[string]error{"bad": nul, "c": down}}
	if err := dropPoison(context.Background(), p, events, &fakeMetrics{}); !errors.Is(err, down) {
		t.Fatalf("暂时性错误应返回、整条重投：%v", err)
	}
}
