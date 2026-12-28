package grpcsvc

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestHealthValidation(t *testing.T) {
	now := time.Now()
	h := collectorHealth{BootID: uuid.NewString(), Sequence: 1, ReportedUnixMs: now.UnixMilli(), QueueLimitBytes: 4 << 20, Capabilities: map[string]capability{"process": {Path: "poll", State: "degraded"}}}
	raw, _ := json.Marshal(h)
	if _, err := parseHealth(string(raw), now); err != nil {
		t.Fatal(err)
	}
	h.Capabilities["netblock"] = capability{Path: "nft-lease", State: "active"}
	h.Capabilities["local-accounts"] = capability{Path: "etc-passwd", State: "unavailable"}
	raw, _ = json.Marshal(h)
	if _, err := parseHealth(string(raw), now); err != nil {
		t.Fatal(err)
	}
	h.Capabilities["files"] = capability{Path: "rdcw", State: "degraded", Reason: "持续 30 分钟收不到文件事件，自检文件改动也没被看到"}
	raw, _ = json.Marshal(h)
	if parsed, err := parseHealth(string(raw), now); err != nil || parsed.Capabilities["files"].Reason == "" {
		t.Fatalf("降级原因丢失: %v", err)
	}
	// 自动重建：未恢复时重建次数跟着原因，恢复后只留恢复次数
	h.Capabilities["files"] = capability{Path: "rdcw", State: "degraded", Reason: "收不到", Rebuilds: 3, Recoveries: 1}
	h.Capabilities["network"] = capability{Path: "etw", State: "active", Recoveries: 2}
	raw, _ = json.Marshal(h)
	if parsed, err := parseHealth(string(raw), now); err != nil || parsed.Capabilities["files"].Rebuilds != 3 || parsed.Capabilities["network"].Recoveries != 2 {
		t.Fatalf("自动重建次数丢失: %v", err)
	}
	h.Receipts = &receiptHealth{Pending: 2, Incomplete: 1}
	raw, _ = json.Marshal(h)
	parsed, err := parseHealth(string(raw), now)
	if err != nil || parsed.Receipts == nil || *parsed.Receipts != *h.Receipts {
		t.Fatalf("回执缓存状态丢失: %v", err)
	}
	for _, change := range []func(*collectorHealth){
		func(h *collectorHealth) { h.Receipts = &receiptHealth{Pending: 256, Incomplete: 1} },
		func(h *collectorHealth) { h.Receipts = &receiptHealth{Pending: ^uint64(0)} },
		func(h *collectorHealth) { h.Sequence = 0 }, func(h *collectorHealth) { h.QueueBytes = 1 << 54 }, func(h *collectorHealth) { h.ReportedUnixMs = now.Add(-6 * time.Minute).UnixMilli() }, func(h *collectorHealth) { h.Capabilities = map[string]capability{"shell": {State: "active"}} }, func(h *collectorHealth) { h.Capabilities = map[string]capability{"process": {State: "perfect"}} },
		func(h *collectorHealth) {
			h.Capabilities = map[string]capability{"process": {State: "active", Reason: "收不到"}}
		},
		func(h *collectorHealth) {
			h.Capabilities = map[string]capability{"process": {State: "degraded", Reason: strings.Repeat("长", 100)}}
		},
		func(h *collectorHealth) {
			h.Capabilities = map[string]capability{"process": {State: "degraded", Rebuilds: 1}}
		},
	} {
		copy := h
		change(&copy)
		raw, _ := json.Marshal(copy)
		if _, err := parseHealth(string(raw), now); err == nil {
			t.Fatal("接受无效状态")
		}
	}
	if _, err := parseHealth(string(raw)+" {}", now); err == nil {
		t.Fatal("接受多个 JSON 对象")
	}
}

// 停止告知：契约字段原样落进快照（camelCase），信号、类型、长度、时刻不对的整份拒绝
func TestHealthStopping(t *testing.T) {
	now := time.Now()
	base := collectorHealth{BootID: uuid.NewString(), Sequence: 9, ReportedUnixMs: now.UnixMilli(), Capabilities: map[string]capability{}}
	head, _ := json.Marshal(base)
	with := func(stop string) string {
		return strings.TrimSuffix(string(head), "}") + `,"stopping":` + stop + `}`
	}
	at := now.UnixMilli()
	good := fmt.Sprintf(`{"atUnixMs":%d,"signal":"SIGTERM","senderPid":1,"senderComm":"systemd","systemState":"running","shutdown":false}`, at)
	parsed, err := parseHealth(with(good), now)
	if err != nil || parsed.Stopping == nil || *parsed.Stopping != (stopping{AtUnixMs: at, Signal: "SIGTERM", SenderPid: 1, SenderComm: "systemd", SystemState: "running"}) {
		t.Fatalf("停止告知丢失: %+v %v", parsed.Stopping, err)
	}
	out, _ := json.Marshal(parsed)
	if !strings.Contains(string(out), `"stopping":{"atUnixMs":`) || !strings.Contains(string(out), `"senderComm":"systemd"`) {
		t.Fatalf("落库字段名应保持 camelCase: %s", out)
	}
	if parsed, err := parseHealth(string(head), now); err != nil || parsed.Stopping != nil {
		t.Fatalf("平时不带 stopping: %+v %v", parsed.Stopping, err)
	}
	if out, _ := json.Marshal(collectorHealth{}); strings.Contains(string(out), "stopping") {
		t.Fatalf("没有停止告知时不应写出 stopping: %s", out)
	}
	for _, bad := range []string{
		fmt.Sprintf(`{"atUnixMs":%d,"signal":"SIGKILL","senderPid":0,"senderComm":"","systemState":"","shutdown":false}`, at),
		fmt.Sprintf(`{"atUnixMs":%d,"signal":"SIGTERM","senderPid":-1,"senderComm":"","systemState":"","shutdown":false}`, at),
		fmt.Sprintf(`{"atUnixMs":%d,"signal":"SIGTERM","senderPid":4294967296,"senderComm":"","systemState":"","shutdown":false}`, at),
		fmt.Sprintf(`{"atUnixMs":%d,"signal":"SIGTERM","senderPid":0,"senderComm":"","systemState":"","shutdown":"yes"}`, at),
		fmt.Sprintf(`{"atUnixMs":%d,"signal":"SIGTERM","senderPid":0,"senderComm":"%s","systemState":"","shutdown":false}`, at, strings.Repeat("a", 257)),
		fmt.Sprintf(`{"atUnixMs":%d,"signal":"SIGTERM","senderPid":0,"senderComm":"bash\nfake","systemState":"","shutdown":false}`, at),
		fmt.Sprintf(`{"atUnixMs":%d,"signal":"SIGTERM","senderPid":0,"senderComm":"","systemState":"%s","shutdown":false}`, at, strings.Repeat("s", 65)),
		fmt.Sprintf(`{"atUnixMs":%d,"signal":"SIGTERM","senderPid":0,"senderComm":"","systemState":"","shutdown":false}`, now.Add(-10*time.Minute).UnixMilli()),
		fmt.Sprintf(`{"atUnixMs":%d,"signal":"SIGTERM","senderPid":0,"senderComm":"","systemState":"","shutdown":false,"exitCode":0}`, at),
		`"SIGTERM"`,
	} {
		if _, err := parseHealth(with(bad), now); err == nil {
			t.Fatalf("接受无效停止告知: %s", bad)
		}
	}
}
