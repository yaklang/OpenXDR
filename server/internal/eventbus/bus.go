// Package eventbus 提供单机直连和 JetStream 集群两种事件传输。
package eventbus

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"math"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nats-io/nats.go"

	"openxdr/server/internal/ingest"
	"openxdr/server/internal/natsretry"
)

const (
	streamName = "OPENXDR_EVENTS"
	subjectAll = "openxdr.events.*"
	// connectorLane 第三方连接器独占的通道：不和第一方采集排同一条队，积压再多也不拖慢 agent
	connectorLane  = "connector"
	processTimeout = 30 * time.Second

	// DefaultMaxBytesGB 事件队列默认磁盘容量上限（GiB），与各部署模板的 max_file_store: 20GB 对齐。
	DefaultMaxBytesGB = 20
)

type Metrics interface {
	Published(source string)
	PublishFailed()
	Failed(stage string)
	SetQueuePending(shard string, count uint64)
	SetQueueReplicasUnhealthy(count int)
	SetQueueSampleTimestamp(shard string, timestamp float64)
}

type Processor interface {
	Process(context.Context, ingest.Envelope) error
}

type Bus interface {
	Publish(context.Context, ingest.Envelope) error
	Ready() bool
	Close() error
}

type connectorSample struct {
	pending uint64
	at      time.Time
}

// ConnectorPending 返回连接器通道积压。无可用采样时按满队列背压，单机直连返回 (0, false)。
func ConnectorPending(bus Bus) (uint64, bool) {
	if b, ok := bus.(*JetStream); ok {
		b.firstSample.Do(func() {
			if b.connectorSample.Load() == nil {
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				b.sampleLane(ctx, connectorLane)
			}
		})
		sample := b.connectorSample.Load()
		if sample == nil || time.Since(sample.at) > time.Minute {
			return math.MaxUint64, true
		}
		return sample.pending, true
	}
	return 0, false
}

type Direct struct {
	processor Processor
	metrics   Metrics
}

func NewDirect(processor Processor, metrics Metrics) *Direct {
	return &Direct{processor: processor, metrics: metrics}
}

func (d *Direct) Publish(ctx context.Context, e ingest.Envelope) error {
	if err := d.processor.Process(ctx, e); err != nil {
		d.metrics.PublishFailed()
		return err
	}
	d.metrics.Published(e.Source)
	return nil
}
func (d *Direct) Ready() bool  { return true }
func (d *Direct) Close() error { return nil }

type JetStream struct {
	nc              *nats.Conn
	js              nats.JetStreamContext
	shards          int
	replicas        int
	metrics         Metrics
	processor       Processor
	mu              sync.Mutex // 保护 subs：采样发现消费者没了会重新订阅
	subs            map[string]*nats.Subscription
	monitorEnd      chan struct{}
	retry           natsretry.Policy
	batchSize       int
	monitorNext     int
	firstSample     sync.Once
	connectorSample atomic.Pointer[connectorSample]
}

func NewJetStream(url, instance string, shards, replicas int, maxBytes int64, maxAge time.Duration, processor Processor, metrics Metrics, batchSize int) (*JetStream, error) {
	if batchSize < 1 || batchSize > MaxBatchSize {
		return nil, fmt.Errorf("QUEUE_BATCH_SIZE 必须在 1..64")
	}
	if shards < 1 || shards > 256 {
		return nil, fmt.Errorf("QUEUE_SHARDS 必须在 1..256")
	}
	if replicas < 1 || replicas > 5 {
		return nil, fmt.Errorf("QUEUE_REPLICAS 必须在 1..5")
	}
	if maxBytes <= 0 {
		return nil, fmt.Errorf("QUEUE_MAX_BYTES_GB 必须大于 0")
	}
	if maxAge != 0 {
		return nil, fmt.Errorf("QUEUE_MAX_AGE_HOURS 必须为 0：已确认但未处理的事件不能按时间过期")
	}
	nc, err := nats.Connect(url,
		nats.Name("openxdr-"+instance),
		nats.MaxReconnects(-1),
		nats.ReconnectWait(time.Second),
		nats.DisconnectErrHandler(func(_ *nats.Conn, err error) { slog.Warn("NATS 连接中断", "err", err) }),
		nats.ReconnectHandler(func(_ *nats.Conn) { slog.Info("NATS 已重连") }),
	)
	if err != nil {
		return nil, err
	}
	js, err := nc.JetStream(nats.PublishAsyncMaxPending(4096))
	if err != nil {
		nc.Close()
		return nil, err
	}
	config := &nats.StreamConfig{
		Name:        streamName,
		Description: fmt.Sprintf("OpenXDR events; shards=%d", shards),
		Subjects:    []string{subjectAll},
		Retention:   nats.WorkQueuePolicy,
		Storage:     nats.FileStorage,
		Replicas:    replicas,
		MaxBytes:    maxBytes,
		MaxAge:      maxAge,
		Discard:     nats.DiscardNew,
	}
	if info, infoErr := js.StreamInfo(streamName); infoErr != nil {
		if _, err = js.AddStream(config); err != nil {
			err = wrapStreamStorageErr(js, maxBytes, err)
			nc.Close()
			return nil, err
		}
	} else if info.Config.Description != "" && info.Config.Description != config.Description {
		nc.Close()
		return nil, fmt.Errorf("QUEUE_SHARDS 与现有 stream 不一致: %q", info.Config.Description)
	} else if (info.Config.MaxBytes <= 0 || maxBytes < info.Config.MaxBytes) || info.State.Bytes > uint64(maxBytes) {
		nc.Close()
		return nil, fmt.Errorf("拒绝在线缩小队列容量；请在停写维护窗口核对积压后调整")
	} else if _, err = js.UpdateStream(config); err != nil {
		err = wrapStreamStorageErr(js, maxBytes, err)
		nc.Close()
		return nil, err
	}
	b := &JetStream{nc: nc, js: js, shards: shards, replicas: replicas, metrics: metrics, monitorEnd: make(chan struct{}), retry: natsretry.Default, batchSize: batchSize, processor: processor, subs: map[string]*nats.Subscription{}}
	for _, lane := range Lanes(shards) {
		metrics.SetQueueSampleTimestamp(lane, 0)
		if err := b.subscribe(lane); err != nil {
			b.Close()
			return nil, fmt.Errorf("创建分片消费者 %s: %w", lane, err)
		}
	}
	go b.monitor()
	return b, nil
}

// subscribe 绑定一条通道的消费者，没有就先建。不能让 QueueSubscribe 顺手建：由客户端库建的消费者，
// 建它的节点一正常退出就被库删掉，别的节点从此收不到，看上去却一切正常。
func (b *JetStream) subscribe(lane string) error {
	durable := "ingest-" + lane
	var createErr error
	if _, err := b.js.ConsumerInfo(streamName, durable); errors.Is(err, nats.ErrConsumerNotFound) {
		_, createErr = b.js.AddConsumer(streamName, &nats.ConsumerConfig{
			Durable: durable, FilterSubject: "openxdr.events." + lane,
			DeliverSubject: "openxdr.deliver." + lane, DeliverGroup: durable,
			DeliverPolicy: nats.DeliverAllPolicy, AckPolicy: nats.AckExplicitPolicy, MaxAckPending: 1,
		})
	}
	// 别的节点可能抢先建好，能绑上就不算失败
	sub, err := b.js.QueueSubscribe("openxdr.events."+lane, durable, func(msg *nats.Msg) { b.consume(lane, msg) },
		nats.Bind(streamName, durable), nats.ManualAck())
	if err != nil {
		return errors.Join(createErr, err)
	}
	b.mu.Lock()
	old := b.subs[lane]
	b.subs[lane] = sub
	b.mu.Unlock()
	if old != nil {
		_ = old.Drain()
	}
	return nil
}

// detached 本节点的订阅已收不到这条通道：消费者没了，或被重建后换了投递主题。
// 旧版节点退出时会删掉它建的消费者，滚动升级期间会遇到
func (b *JetStream) detached(lane string, info *nats.ConsumerInfo, err error) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	sub := b.subs[lane]
	return sub != nil && (errors.Is(err, nats.ErrConsumerNotFound) || err == nil && info.Config.DeliverSubject != sub.Subject)
}

func (b *JetStream) consume(lane string, msg *nats.Msg) {
	events, decodeErr := decodeMessage(msg.Data)
	if decodeErr != nil {
		b.metrics.Failed("decode")
		_ = msg.Term()
		return
	}
	connectorBatch := lane == connectorLane && len(events) > 1
	if connectorBatch {
		done := make(chan struct{})
		defer close(done)
		go keepPending(msg, done)
	}
	ctx, cancel := context.WithTimeout(context.Background(), processTimeout)
	err := processMessage(ctx, b.processor, events)
	timedOut := err != nil && (errors.Is(err, context.DeadlineExceeded) || ctx.Err() == context.DeadlineExceeded)
	if poison(err) || connectorBatch && timedOut {
		if connectorBatch {
			// 原批次的截止时间不能沿用，每条各有自己的处理预算。
			ctx = context.Background()
		}
		err = dropPoison(ctx, b.processor, events, b.metrics)
	}
	cancel()
	if err != nil {
		slog.Error("队列事件处理失败", "event", events[0].ID, "batch_size", len(events), "err", err)
		_ = msg.NakWithDelay(time.Second)
		return
	}
	_ = msg.Ack()
}

// 拆批重做可能超过 JetStream 的默认确认期限，处理期间续期以免并发重投。
func keepPending(msg *nats.Msg, done <-chan struct{}) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return
		case <-ticker.C:
			_ = msg.InProgress()
		}
	}
}

// poison 数据本身不合法（内容不合约定，或 SQLSTATE 22 类，如 jsonb 拒收 NUL 的 22P05）：重投多少次都一样失败。
// 分片消费者是 MaxAckPending(1)，这种消息无限 Nak 会卡死整个分片；库不可用这类暂时性错误不算，照旧重投
func poison(err error) bool {
	var pgErr *pgconn.PgError
	return errors.Is(err, ingest.ErrInvalid) || errors.As(err, &pgErr) && strings.HasPrefix(pgErr.Code, "22")
}

// dropPoison 批处理超时或有坏数据时逐条重做。只丢弃确认的数据错误并记日志与指标，
// 其他错误返回，整条消息照旧重投
func dropPoison(ctx context.Context, processor Processor, events []ingest.Envelope, metrics Metrics) error {
	for _, e := range events {
		var err error
		if e.Connector != nil {
			itemCtx, cancel := context.WithTimeout(ctx, processTimeout)
			err = processor.Process(itemCtx, e)
			cancel()
		} else {
			err = processor.Process(ctx, e)
		}
		if poison(err) {
			metrics.Failed("poison")
			slog.Error("队列事件数据不合法，丢弃", "event", e.ID, "source", e.Source, "err", err)
			continue
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (b *JetStream) Publish(ctx context.Context, e ingest.Envelope) error {
	body, err := e.Marshal()
	if err != nil {
		return err
	}
	if err := b.publishMessage(ctx, body, b.laneOf(e), e.ID.String()); err != nil {
		return err
	}
	b.metrics.Published(e.Source)
	return nil
}

func (b *JetStream) publishMessage(ctx context.Context, body []byte, lane, id string) error {
	msg := nats.NewMsg("openxdr.events." + lane)
	msg.Data = body
	msg.Header.Set(nats.MsgIdHdr, id)
	// 仅重试能证明未入队的错误；超时仍交给来源端重投，由事件 ID 保证幂等。
	err := b.retry.Do(ctx, func() error {
		_, err := b.js.PublishMsg(msg, nats.Context(ctx))
		return err
	}, notStored)
	if err != nil {
		b.metrics.PublishFailed()
	}
	return err
}

// jsClusterNotLeader nats-server 的 JSClusterNotLeaderErr（err_code 10009），nats.go 没有导出常量
const jsClusterNotLeader nats.ErrorCode = 10009

// jsStorageResourcesExceeded nats-server 的 JSStorageResourcesExceededErr（err_code 10047），nats.go 没有导出常量
const jsStorageResourcesExceeded nats.ErrorCode = 10047

func isStorageResourceErr(err error) bool {
	var api *nats.APIError
	if !errors.As(err, &api) {
		return false
	}
	return api.ErrorCode == jsStorageResourcesExceeded || api.ErrorCode == nats.JSErrCodeInsufficientResourcesErr
}

func wrapStreamStorageErr(js nats.JetStreamContext, maxBytes int64, err error) error {
	if !isStorageResourceErr(err) {
		return err
	}
	var maxStore int64
	var reserved uint64
	if js != nil {
		if acc, accErr := js.AccountInfo(nats.MaxWait(2 * time.Second)); accErr == nil && acc != nil {
			maxStore = acc.Limits.MaxStore
			reserved = acc.ReservedStore
		}
	}
	return formatStreamStorageErr(maxBytes, maxStore, reserved, err)
}

func formatStreamStorageErr(maxBytes, accountMaxStore int64, reserved uint64, err error) error {
	req := formatByteSize(uint64(max(maxBytes, 0)))
	if accountMaxStore > 0 {
		return fmt.Errorf(
			"JetStream 文件存储配额不足（流 %s 请求容量 %s，当前存储上限 %s，已预留 %s）：请检查 NATS 配置 jetstream.max_file_store（未配置时按所在分区空闲空间的 75%% 计算）、磁盘剩余空间或 QUEUE_MAX_BYTES_GB: %w",
			streamName, req, formatByteSize(uint64(accountMaxStore)), formatByteSize(reserved), err,
		)
	}
	return fmt.Errorf(
		"JetStream 文件存储配额不足（流 %s 请求容量 %s，超过 NATS 存储上限）：请检查 NATS 配置 jetstream.max_file_store（未配置时按所在分区空闲空间的 75%% 计算）、磁盘剩余空间或 QUEUE_MAX_BYTES_GB: %w",
		streamName, req, err,
	)
}

func formatByteSize(n uint64) string {
	const (
		mib = 1 << 20
		gib = 1 << 30
	)
	switch {
	case n >= gib:
		if n%gib == 0 {
			return fmt.Sprintf("%d GiB", n/gib)
		}
		return fmt.Sprintf("%.2f GiB", float64(n)/float64(gib))
	case n >= mib:
		if n%mib == 0 {
			return fmt.Sprintf("%d MiB", n/mib)
		}
		return fmt.Sprintf("%.2f MiB", float64(n)/float64(mib))
	default:
		return fmt.Sprintf("%d B", n)
	}
}

// notStored 能证明流没有收下这条消息的发布错误，重发安全：
//   - ErrNoStreamResponse / ErrNoResponders：流 leader 只在当选后订阅主题，选主空档里没人订阅，
//     NATS 直接回 no responders，消息根本没进任何副本（nats.go 自己已先重试两次）
//   - 503「raft: not leader」：旧 leader 收到消息时已卸任，raft 提案被拒、没有写入日志
//   - 10009 集群非 leader：在提案前就拒绝
//
// 超时等「可能已写入」的错误不在此列，按原样报错。即便误判，Nats-Msg-Id 去重窗口与
// 事件稳定 ID 的主键幂等也保证重发不会产生重复事件。
func notStored(err error) bool {
	if errors.Is(err, nats.ErrNoStreamResponse) || errors.Is(err, nats.ErrNoResponders) {
		return true
	}
	var api *nats.APIError
	if !errors.As(err, &api) {
		return false
	}
	return api.ErrorCode == jsClusterNotLeader || (api.Code == 503 && api.ErrorCode == 0 && api.Description == "raft: not leader")
}

func (b *JetStream) Ready() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.nc.IsConnected() || len(b.subs) != len(Lanes(b.shards)) {
		return false
	}
	for _, sub := range b.subs {
		if !sub.IsValid() {
			return false
		}
	}
	return true
}

func (b *JetStream) Close() error {
	select {
	case <-b.monitorEnd:
	default:
		close(b.monitorEnd)
	}
	// 连接排空时一并排空全部订阅
	_ = b.nc.Drain()
	// Drain 为异步调用，阻塞等待在途分片回调与 Ack 排空完成（上限 10 秒），避免 DB 先于消费者关闭
	deadline := time.Now().Add(10 * time.Second)
	for !b.nc.IsClosed() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	return nil
}

func (b *JetStream) monitor() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-b.monitorEnd:
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			b.sampleQueue(ctx)
			cancel()
		}
	}
}

// 全轮共用截止时间，避免分片逐个超时拖住副本健康度更新。
func (b *JetStream) sampleQueue(ctx context.Context) {
	info, err := b.js.StreamInfo(streamName, nats.Context(ctx))
	b.metrics.SetQueueReplicasUnhealthy(unhealthyReplicas(info, err, b.replicas))
	lanes := Lanes(b.shards)
	for i := 0; i < len(lanes) && ctx.Err() == nil; i++ {
		select {
		case <-b.monitorEnd:
			return
		default:
		}
		shard := lanes[b.monitorNext]
		b.monitorNext = (b.monitorNext + 1) % len(lanes)
		b.sampleLane(ctx, shard)
	}
}

func (b *JetStream) sampleLane(ctx context.Context, shard string) {
	info, err := b.js.ConsumerInfo(streamName, "ingest-"+shard, nats.Context(ctx))
	if b.detached(shard, info, err) {
		slog.Warn("队列消费者已被删除或重建，重新订阅", "shard", shard, "err", b.subscribe(shard))
		return
	}
	if err != nil {
		return
	}
	pending := info.NumPending + uint64(info.NumAckPending)
	now := time.Now()
	if shard == connectorLane {
		b.connectorSample.Store(&connectorSample{pending: pending, at: now})
	}
	b.metrics.SetQueuePending(shard, pending)
	b.metrics.SetQueueSampleTimestamp(shard, float64(now.Unix()))
}

// unhealthyReplicas 不在同步状态的副本数。StreamInfo 由流 leader 应答，答得上来就算 leader 健康；
// 答不上来（没有 leader、失去多数）按全部副本不健康计——副本静默掉队正是需要告警的情形。
func unhealthyReplicas(info *nats.StreamInfo, err error, replicas int) int {
	if err != nil || info == nil {
		return replicas
	}
	healthy := 1
	if info.Cluster != nil {
		for _, peer := range info.Cluster.Replicas {
			if peer.Current && !peer.Offline {
				healthy++
			}
		}
	}
	return max(replicas-healthy, 0)
}

// Lanes 队列的全部通道：按资产分的分片，加上连接器独占的一条。
func Lanes(shards int) []string {
	out := make([]string, shards, shards+1)
	for i := range out {
		out[i] = fmt.Sprintf("%02x", i)
	}
	return append(out, connectorLane)
}

func (b *JetStream) laneOf(e ingest.Envelope) string {
	if e.Connector != nil {
		return connectorLane
	}
	return fmt.Sprintf("%02x", shardOf(e.PartitionKey, b.shards))
}

func shardOf(key string, shards int) int {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return int(h.Sum32() % uint32(shards))
}

func InstanceName(hostname string, pid int) string { return hostname + "-" + strconv.Itoa(pid) }
