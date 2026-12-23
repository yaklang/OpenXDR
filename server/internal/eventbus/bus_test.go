package eventbus

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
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
	if !poison(nul) || !poison(fmt.Errorf("还原: %w", ingest.ErrInvalid)) || poison(down) || poison(context.DeadlineExceeded) || poison(nil) {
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

func TestStreamStorageErrorDiagnostics(t *testing.T) {
	storageErr := &nats.APIError{Code: 500, ErrorCode: jsStorageResourcesExceeded, Description: "insufficient storage resources available"}
	if !isStorageResourceErr(storageErr) {
		t.Fatal("应识别 err_code 10047 为存储配额错误")
	}
	if !isStorageResourceErr(&nats.APIError{Code: 500, ErrorCode: nats.JSErrCodeInsufficientResourcesErr, Description: "insufficient resources"}) {
		t.Fatal("应识别 err_code 10023 为存储配额错误")
	}
	otherErr := &nats.APIError{Code: 503, ErrorCode: jsClusterNotLeader, Description: "cluster not leader"}
	if isStorageResourceErr(otherErr) {
		t.Fatal("不应把非存储错误误判为存储配额错误")
	}
	if got := wrapStreamStorageErr(nil, 20<<30, otherErr); got != otherErr {
		t.Fatalf("非存储错误应原样返回：%v", got)
	}

	wrapped := formatStreamStorageErr(20<<30, -1, 0, storageErr)
	var api *nats.APIError
	if !errors.As(wrapped, &api) || api.ErrorCode != jsStorageResourcesExceeded {
		t.Fatalf("包装后的错误应保留原始 APIError：%v", wrapped)
	}
	for _, want := range []string{streamName, "20 GiB", "max_file_store", "75%", "QUEUE_MAX_BYTES_GB"} {
		if !strings.Contains(wrapped.Error(), want) {
			t.Errorf("错误提示缺少 %q：%v", want, wrapped)
		}
	}

	withLimits := formatStreamStorageErr(20<<30, 14441827533, 512<<20, storageErr)
	for _, want := range []string{"20 GiB", "13.45 GiB", "512 MiB"} {
		if !strings.Contains(withLimits.Error(), want) {
			t.Errorf("带账户配额的错误提示缺少 %q：%v", want, withLimits)
		}
	}
}

// 各部署模板的 NATS 配置都必须显式设置 max_file_store，且不低于默认 QUEUE_MAX_BYTES_GB（20 GiB），
// 防止未设上限时 NATS 按所在分区空闲空间的 75% 动态收缩，导致同盘 PostgreSQL 增长后重启恢复事件流失败。
func TestDeployNATSConfigsMeetDefaultStreamQuota(t *testing.T) {
	wantMin := uint64(DefaultMaxBytesGB) << 30
	re := regexp.MustCompile(`(?m)^\s*max_file_store\s*[:=]\s*([0-9]+)\s*([A-Za-z]*)\s*(?:#.*)?$`)
	for _, rel := range []string{
		filepath.Join("deploy", "nats.conf"),
		filepath.Join("deploy", "ha", "nats.conf"),
		filepath.Join("deploy", "ha", "witness-nats.conf"),
	} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "..", rel))
		if err != nil {
			t.Fatalf("读取 %s 失败：%v", rel, err)
		}
		m := re.FindSubmatch(raw)
		if len(m) < 3 {
			t.Fatalf("%s 未显式配置 max_file_store", rel)
		}
		got, err := parseNATSSize(string(m[1]), string(m[2]))
		if err != nil {
			t.Fatalf("解析 %s 的 max_file_store 失败：%v", rel, err)
		}
		if got < wantMin {
			t.Errorf("%s 的 max_file_store=%d 小于默认流容量 %d（%d GiB）", rel, got, wantMin, DefaultMaxBytesGB)
		}
	}
}

// 按 nats-server conf/parse.go 规则解析容量单位：单字母为 1000 进制，带 b/i 后缀为 1024 进制。
func parseNATSSize(numStr, suffix string) (uint64, error) {
	n, err := strconv.ParseUint(numStr, 10, 64)
	if err != nil {
		return 0, err
	}
	switch strings.ToLower(suffix) {
	case "":
		return n, nil
	case "k":
		return n * 1000, nil
	case "kb", "ki", "kib":
		return n * 1024, nil
	case "m":
		return n * 1000 * 1000, nil
	case "mb", "mi", "mib":
		return n * (1 << 20), nil
	case "g":
		return n * 1000 * 1000 * 1000, nil
	case "gb", "gi", "gib":
		return n * (1 << 30), nil
	case "t":
		return n * 1000 * 1000 * 1000 * 1000, nil
	case "tb", "ti", "tib":
		return n * (1 << 40), nil
	default:
		return 0, fmt.Errorf("未知容量单位 %q", suffix)
	}
}
