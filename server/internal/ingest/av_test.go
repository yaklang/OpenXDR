package ingest

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"openxdr/server/internal/av"
	"openxdr/server/internal/intel"
)

const avSHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func avEvent(t *testing.T, verdict string, mutate func(map[string]any)) av.Event {
	t.Helper()
	doc := map[string]any{
		"eventId":   "evt-1",
		"timestamp": "2026-10-21T10:20:30+08:00",
		"engine":    "clamav",
		"verdict":   verdict,
		"signature": "Win.Test.EICAR_HDB-1",
		"file":      map[string]any{"path": "/tmp/eicar.com", "sha256": avSHA, "size": 68},
		"asset":     map[string]any{"hostname": "host-1", "ip": "10.0.0.5"},
	}
	if mutate != nil {
		mutate(doc)
	}
	raw, _ := json.Marshal(doc)
	event, err := av.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return event
}

func TestAVStableEnvelope(t *testing.T) {
	origin := av.Origin{IntegrationID: uuid.New(), Observer: "integ-1", GroupID: uuid.New(), Received: time.Now().UTC()}
	event := avEvent(t, "malicious", nil)
	a := AVEnvelope(origin, event)
	if err := a.Validate(); err != nil {
		t.Fatal(err)
	}
	if a.Source != "av" || a.ClassUID != 2004 || !a.Timestamp.Equal(event.Time) || a.AV == nil || a.AV.Observer != "integ-1" {
		t.Fatalf("信封基础字段错误: %+v", a)
	}
	if a.ID != StableID("av", origin.GroupID.String(), origin.Observer, event.CanonicalID(), event.Time.UTC().Format(time.RFC3339Nano)) {
		t.Fatal("稳定 ID 不对")
	}
	if a.PartitionKey != "av|"+origin.GroupID.String()+"|integ-1|host-1" {
		t.Fatalf("分片键不对: %q", a.PartitionKey)
	}
	if a.FingerprintSuffix != "|av|integ-1|clamav|malicious|"+event.Signature+"|"+avSHA+"|"+event.File.Path {
		t.Fatalf("指纹后缀不对: %q", a.FingerprintSuffix)
	}
	// 相同规范化事件重传得到同一 ID
	b := AVEnvelope(origin, avEvent(t, "malicious", nil))
	if a.ID != b.ID {
		t.Fatal("重传应幂等")
	}
	// 复用 eventId 却换了时间的是另一条事件
	later := event
	later.Time = event.Time.Add(time.Second)
	if a.ID == AVEnvelope(origin, later).ID {
		t.Fatal("同 eventId 不同时间不应共用事件 ID")
	}
	// 可疑升级成恶意、同一样本换了路径都要单独出告警
	suspicious, moved := avEvent(t, "suspicious", nil), event
	moved.File.Path = "/srv/eicar.com"
	for _, other := range []av.Event{suspicious, moved} {
		if s := AVEnvelope(origin, other).FingerprintSuffix; s == a.FingerprintSuffix {
			t.Fatalf("判定或路径不同应各自出告警: %q", s)
		}
	}
	// 不同组不能共用事件身份
	origin.GroupID = uuid.New()
	if a.ID == AVEnvelope(origin, event).ID {
		t.Fatal("不同组不能共用事件身份")
	}
	// 非 AV 事件不得携带 AV 来源，AV 事件缺来源应拒绝
	bad := a
	bad.Source = "agent"
	if bad.Validate() == nil {
		t.Fatal("非 AV 事件不得携带 AV 来源")
	}
	bad = a
	bad.AV = nil
	if bad.Validate() == nil {
		t.Fatal("AV 事件缺来源应拒绝")
	}
	noInteg := a.AV
	noInteg = &av.Origin{Observer: a.AV.Observer, GroupID: a.AV.GroupID, Received: a.AV.Received}
	bad = a
	bad.AV = noInteg
	if bad.Validate() == nil {
		t.Fatal("AV 信封缺集成 ID 应拒绝")
	}
	// raw 是规范化 JSON，且带 metadata 与 file 字段
	var obj struct {
		Metadata map[string]any `json:"metadata"`
		File     map[string]any `json:"file"`
		AV       map[string]any `json:"av"`
		Asset    map[string]any `json:"asset"`
	}
	if err := json.Unmarshal(a.Raw, &obj); err != nil {
		t.Fatal(err)
	}
	if obj.Metadata["av_engine"] != "clamav" || obj.Metadata["av_verdict"] != "malicious" || obj.File["sha256"] != avSHA || obj.AV["signature"] != event.Signature {
		t.Fatalf("raw 结构不对: %s", a.Raw)
	}
}

func TestAVEnvelopeRoundTrip(t *testing.T) {
	origin := av.Origin{IntegrationID: uuid.New(), Observer: "obs", GroupID: uuid.New(), Received: time.Now().UTC()}
	event := avEvent(t, "clean", func(doc map[string]any) {
		doc["asset"] = map[string]any{}
	})
	e := AVEnvelope(origin, event)
	body, err := e.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	got, err := Unmarshal(body)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != e.ID || got.AVEvent == nil {
		t.Fatalf("信封往返丢失 AV 数据: %+v", got)
	}
	re, err := av.Parse(got.AVEvent)
	if err != nil || re.CanonicalID() != event.CanonicalID() || !re.Clean() {
		t.Fatalf("av_event 应可反解: %v %+v", err, re)
	}
	if e.PartitionKey != "av|"+origin.GroupID.String()+"|obs|"+avSHA {
		t.Fatalf("无主机名/IP 时按 sha256 归属: %q", e.PartitionKey)
	}
	// 缺路径与 sha256 的 raw 在 Parse 已拒绝
	if strings.TrimSpace(string(e.Raw)) == "" {
		t.Fatal("raw 为空")
	}
}

// 指纹是去重表主键：短的原样保留，超长的有上限，且仍按完整内容区分
func TestAlertFingerprintIsBounded(t *testing.T) {
	hit := intel.Hit{RuleID: "r"}
	of := func(path string) string {
		return alertFingerprint(Envelope{PartitionKey: "p", FingerprintSuffix: "|" + path}, hit, origin{})
	}
	if got := of("/tmp/a"); got != "r|p|/tmp/a" {
		t.Fatalf("短指纹应保持原样：%q", got)
	}
	long := strings.Repeat("深", 1300)
	a, b := of(long+"a"), of(long+"b")
	if len(a) > maxFingerprint || !utf8.ValidString(a) {
		t.Fatalf("超长指纹应截短成合法文本：%d 字节", len(a))
	}
	if a == b || a != of(long+"a") {
		t.Fatal("超长指纹应稳定，且只在末尾不同的也要区分")
	}
}
