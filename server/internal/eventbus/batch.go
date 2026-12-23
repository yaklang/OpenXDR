package eventbus

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"openxdr/server/internal/ingest"
)

const MaxBatchSize = 64
const maxBatchBytes = 256 << 10

// ErrPayloadTooLarge 单条事件信封编码后超过传输层单消息上限；在发布前预检并返回，避免半批提交或永久 503。
var ErrPayloadTooLarge = errors.New("事件编码后超过队列单条消息上限")

// PayloadTooLargeItem 批发布预检中单条超限记录（Index 为传给 PublishBatch 的 0-based 下标）。
type PayloadTooLargeItem struct {
	Index int
	Size  int
}

// PayloadTooLargeError 批发布预检发现一条或多条信封超过队列单消息上限时返回。
type PayloadTooLargeError struct {
	Limit int
	Items []PayloadTooLargeItem
}

func (e *PayloadTooLargeError) Error() string {
	if len(e.Items) == 0 {
		return ErrPayloadTooLarge.Error()
	}
	return fmt.Sprintf("%s: 共 %d 条超限（首条第 %d 条 %d 字节超过上限 %d）", ErrPayloadTooLarge, len(e.Items), e.Items[0].Index+1, e.Items[0].Size, e.Limit)
}

func (e *PayloadTooLargeError) Unwrap() error { return ErrPayloadTooLarge }

type batchProcessor interface {
	ProcessBatch(context.Context, []ingest.Envelope) error
}

type batchPublisher interface {
	BatchSize() int
	PublishBatch(context.Context, []ingest.Envelope) error
}

// BatchSize 仅对显式启用批消息的队列攒批，单机与旧消息发布保持原行为。
func BatchSize(bus Bus) int {
	if b, ok := bus.(batchPublisher); ok {
		return b.BatchSize()
	}
	return 1
}

func PublishBatch(ctx context.Context, bus Bus, events []ingest.Envelope) error {
	if b, ok := bus.(batchPublisher); ok {
		return b.PublishBatch(ctx, events)
	}
	for _, e := range events {
		if err := bus.Publish(ctx, e); err != nil {
			return err
		}
	}
	return nil
}

func (b *JetStream) BatchSize() int { return b.batchSize }

func (b *JetStream) singlePayloadLimit() int {
	var maxPayload int64
	if b.maxPayloadFn != nil {
		maxPayload = b.maxPayloadFn()
	} else if b.nc != nil {
		maxPayload = b.nc.MaxPayload()
	}
	if limit := int(maxPayload) - 512; limit > 0 {
		return limit
	}
	return maxBatchBytes
}

// PublishBatch 只合并相邻的同资产事件，数量和编码后字节均有上限。
// 发送前先整批校验并预检单条编码大小，避免半批失败或客户端原样重试永远 503。
// 旧节点退出前必须保持 batchSize=1；消费端始终同时接受单事件与批消息。
func (b *JetStream) PublishBatch(ctx context.Context, events []ingest.Envelope) error {
	singleLimit := b.singlePayloadLimit()
	encoded := make([]json.RawMessage, len(events))
	var oversized []PayloadTooLargeItem
	for i, e := range events {
		if err := e.Validate(); err != nil {
			return err
		}
		raw, err := e.Marshal()
		if err != nil {
			return err
		}
		if len(raw) > singleLimit {
			oversized = append(oversized, PayloadTooLargeItem{Index: i, Size: len(raw)})
			continue
		}
		encoded[i] = raw
	}
	if len(oversized) > 0 {
		return &PayloadTooLargeError{Limit: singleLimit, Items: oversized}
	}
	limit := min(maxBatchBytes, singleLimit)
	for start := 0; start < len(events); {
		end, size := start+1, len(encoded[start])+2
		for end < len(events) && end-start < b.batchSize && events[end].PartitionKey == events[start].PartitionKey && size+len(encoded[end])+1 <= limit {
			size += len(encoded[end]) + 1
			end++
		}
		if end-start == 1 {
			if err := b.publishMessage(ctx, encoded[start], events[start].PartitionKey, events[start].ID.String()); err != nil {
				return err
			}
			b.metrics.Published(events[start].Source)
		} else {
			body, err := json.Marshal(encoded[start:end])
			if err != nil {
				return err
			}
			id := ingest.StableID("queue-batch-v1", string(body))
			if err := b.publishMessage(ctx, body, events[start].PartitionKey, id.String()); err != nil {
				return err
			}
			for _, e := range events[start:end] {
				b.metrics.Published(e.Source)
			}
		}
		start = end
	}
	return nil
}

func decodeMessage(body []byte) ([]ingest.Envelope, error) {
	body = bytes.TrimSpace(body)
	if len(body) == 0 || body[0] != '[' {
		e, err := ingest.Unmarshal(body)
		if err != nil {
			return nil, err
		}
		return []ingest.Envelope{e}, nil
	}
	var events []ingest.Envelope
	if err := json.Unmarshal(body, &events); err != nil {
		return nil, err
	}
	if len(events) == 0 || len(events) > MaxBatchSize {
		return nil, fmt.Errorf("批消息事件数必须在 1..64")
	}
	for _, e := range events {
		if err := e.Validate(); err != nil {
			return nil, err
		}
		if e.PartitionKey != events[0].PartitionKey {
			return nil, fmt.Errorf("批消息不能跨资产分区")
		}
	}
	return events, nil
}

func processMessage(ctx context.Context, processor Processor, events []ingest.Envelope) error {
	if len(events) == 1 {
		return processor.Process(ctx, events[0])
	}
	p, ok := processor.(batchProcessor)
	if !ok {
		return fmt.Errorf("事件处理器不支持批事务")
	}
	return p.ProcessBatch(ctx, events)
}
