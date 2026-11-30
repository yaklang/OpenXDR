package grpcsvc

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	"openxdr/server/internal/enroll"
	"openxdr/server/internal/ingest"
	"openxdr/server/pb"
)

func rawToMap(t *testing.T, f *pb.FlowRecord) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(flowRaw(f), &m); err != nil {
		t.Fatalf("flowRaw 产物应为合法 JSON：%v", err)
	}
	return m
}

func TestFlowRawDNSRcodeAndAnswers(t *testing.T) {
	m := rawToMap(t, &pb.FlowRecord{
		Protocol:   17,
		SrcIp:      "10.0.0.1",
		DstIp:      "8.8.8.8",
		DnsQuery:   "cdn.example.com",
		DnsRcode:   3,
		DnsAnswers: []string{"93.184.216.34", "2001:db8::1"},
	})
	query, ok := m["query"].(map[string]any)
	if !ok {
		t.Fatalf("DNS 会话应有 query 对象：%v", m)
	}
	if query["hostname"] != "cdn.example.com" {
		t.Fatalf("query.hostname 不对：%v", query)
	}
	// JSON 数字解出来是 float64
	if query["rcode_id"] != float64(3) {
		t.Fatalf("query.rcode_id 应为 3：%v", query)
	}
	answers, ok := m["answers"].([]any)
	if !ok || len(answers) != 2 {
		t.Fatalf("answers 应为两个元素：%v", m["answers"])
	}
	// 键名必须是 ip，intel 按键名递归收集才能撞上情报
	first, ok := answers[0].(map[string]any)
	if !ok || first["ip"] != "93.184.216.34" {
		t.Fatalf("answers[0].ip 不对：%v", answers[0])
	}
	second, ok := answers[1].(map[string]any)
	if !ok || second["ip"] != "2001:db8::1" {
		t.Fatalf("answers[1].ip 不对：%v", answers[1])
	}
}

func TestFlowRawDNSNoAnswers(t *testing.T) {
	m := rawToMap(t, &pb.FlowRecord{Protocol: 17, DnsQuery: "nx.example"})
	if _, ok := m["answers"]; ok {
		t.Fatalf("无应答 IP 不应写 answers 键：%v", m)
	}
	// rcode_id 对 DNS 会话恒存在（0 = NOERROR 或未抓到应答）
	query := m["query"].(map[string]any)
	if query["rcode_id"] != float64(0) {
		t.Fatalf("rcode_id 缺省应为 0：%v", query)
	}
}

func TestFlowRawTLSJA3S(t *testing.T) {
	m := rawToMap(t, &pb.FlowRecord{
		Protocol:   6,
		TlsSni:     "c2.example",
		TlsVersion: "TLS 1.3",
		TlsAlpn:    "h2",
		Ja3:        "ja3-hash",
		Ja3S:       "ja3s-hash",
	})
	tls, ok := m["tls"].(map[string]any)
	if !ok {
		t.Fatalf("应有 tls 对象：%v", m)
	}
	if tls["sni"] != "c2.example" || tls["version"] != "TLS 1.3" || tls["alpn"] != "h2" || tls["ja3_hash"] != "ja3-hash" || tls["ja3s_hash"] != "ja3s-hash" {
		t.Fatalf("tls 对象字段不对：%v", tls)
	}
}

func TestFlowRawJA3SAlone(t *testing.T) {
	// 只抓到 ServerHello 的流也要出 tls.ja3s_hash
	m := rawToMap(t, &pb.FlowRecord{Protocol: 6, Ja3S: "ja3s-hash"})
	tls, ok := m["tls"].(map[string]any)
	if !ok {
		t.Fatalf("仅 JA3S 也应有 tls 对象：%v", m)
	}
	if tls["ja3s_hash"] != "ja3s-hash" {
		t.Fatalf("ja3s_hash 不对：%v", tls)
	}
	if _, ok := tls["sni"]; ok {
		t.Fatalf("无 SNI 不应写 sni 键：%v", tls)
	}
}

func TestFlowRawTLSCert(t *testing.T) {
	m := rawToMap(t, &pb.FlowRecord{
		Protocol:          6,
		TlsSni:            "c2.example",
		TlsCertSubject:    "evil.selfsigned",
		TlsCertIssuer:     "evil.selfsigned",
		TlsCertSelfSigned: true,
		TlsCertNotBefore:  1754000000,
		TlsCertNotAfter:   1786000000,
	})
	tls, ok := m["tls"].(map[string]any)
	if !ok {
		t.Fatalf("应有 tls 对象：%v", m)
	}
	cert, ok := tls["cert"].(map[string]any)
	if !ok {
		t.Fatalf("应有 tls.cert 对象：%v", tls)
	}
	if cert["subject"] != "evil.selfsigned" || cert["issuer"] != "evil.selfsigned" {
		t.Fatalf("cert subject/issuer 不对：%v", cert)
	}
	if cert["self_signed"] != true {
		t.Fatalf("cert self_signed 应为 true：%v", cert)
	}
	if cert["not_before"] != float64(1754000000) || cert["not_after"] != float64(1786000000) {
		t.Fatalf("cert 有效期不对：%v", cert)
	}
}

func TestFlowRawNoCertNoCertKey(t *testing.T) {
	// 证书字段为空（TLS 1.3 或没抓到 Certificate）时不应写 tls.cert
	m := rawToMap(t, &pb.FlowRecord{Protocol: 6, TlsSni: "a.example"})
	tls, ok := m["tls"].(map[string]any)
	if !ok {
		t.Fatalf("应有 tls 对象：%v", m)
	}
	if _, ok := tls["cert"]; ok {
		t.Fatalf("无证书不应写 cert 键：%v", tls)
	}
}

func TestConnTuple(t *testing.T) {
	tcp := &pb.FlowRecord{Protocol: protoTCP, SrcIp: "1.2.3.4", SrcPort: 443, DstIp: "5.6.7.8", DstPort: 52432}
	if got := connTuple(tcp); got != "tcp:1.2.3.4:443>5.6.7.8:52432" {
		t.Errorf("tcp 连接元组 = %q，期望 tcp:1.2.3.4:443>5.6.7.8:52432", got)
	}
	udp := &pb.FlowRecord{Protocol: 17, SrcIp: "10.0.0.1", SrcPort: 53, DstIp: "10.0.0.2", DstPort: 5353}
	if got := connTuple(udp); got != "udp:10.0.0.1:53>10.0.0.2:5353" {
		t.Errorf("udp 连接元组 = %q，期望 udp:10.0.0.1:53>10.0.0.2:5353", got)
	}
	// 未知协议按 udp 处理，保证去重键不随协议字段漂移
	other := &pb.FlowRecord{Protocol: 0, SrcIp: "1.1.1.1", SrcPort: 1, DstIp: "2.2.2.2", DstPort: 2}
	if got := connTuple(other); got != "udp:1.1.1.1:1>2.2.2.2:2" {
		t.Errorf("未知协议连接元组 = %q，期望按 udp 处理", got)
	}
}

// 只握手标注只在为真时出现，没有其它 TLS 元数据也要建 tls 对象
func TestFlowRawHandshakeOnly(t *testing.T) {
	m := rawToMap(t, &pb.FlowRecord{Protocol: 6, TlsHandshakeOnly: true})
	if tls, ok := m["tls"].(map[string]any); !ok || tls["handshake_only"] != true {
		t.Fatalf("应标注 tls.handshake_only：%v", m)
	}
	m = rawToMap(t, &pb.FlowRecord{Protocol: 6, TlsSni: "a.example"})
	if _, ok := m["tls"].(map[string]any)["handshake_only"]; ok {
		t.Fatalf("没跟上或发了请求不应写 handshake_only：%v", m)
	}
}

// 源地址纳管归源，否则归目的，两头都不纳管不归属
func TestFlowAsset(t *testing.T) {
	gw, web := uuid.New(), uuid.New()
	byIP := map[string]*uuid.UUID{"203.0.113.10": &gw, "10.0.0.5": &web}
	osByIP := map[string]string{"203.0.113.10": "linux", "10.0.0.5": "windows"}
	cases := []struct {
		src, dst string
		want     *uuid.UUID
		os       string
	}{
		{"10.0.0.5", "203.0.113.10", &web, "windows"},
		{"198.51.100.7", "203.0.113.10", &gw, "linux"},
		{"198.51.100.7", "192.0.2.1", nil, ""},
	}
	for _, c := range cases {
		id, os := flowAsset(&pb.FlowRecord{SrcIp: c.src, DstIp: c.dst}, byIP, osByIP)
		if id != c.want || os != c.os {
			t.Errorf("%s>%s：want %v %q got %v %q", c.src, c.dst, c.want, c.os, id, os)
		}
	}
}

// SensorRegisterResponse 含 upgrade_signature 字段的 protobuf 编解码往返与 SensorDist 签名读取。
func TestSensorRegisterResponseSignatureRoundtrip(t *testing.T) {
	dir := t.TempDir()
	sig := bytes.Repeat([]byte{0x42}, 64)
	sigPath := filepath.Join(dir, "openxdr-sensor-linux-amd64.sig")
	if err := os.WriteFile(sigPath, []byte(hex.EncodeToString(sig)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dist := enroll.SensorDist(dir)
	gotSig := dist.Signature("linux-amd64")
	if !bytes.Equal(gotSig, sig) {
		t.Fatalf("SensorDist 应读出 64 字节签名：%x", gotSig)
	}

	orig := &pb.SensorRegisterResponse{
		UpgradeSha256:    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
		UpgradePlatform:  "linux-amd64",
		UpgradeSignature: gotSig,
	}
	wire, err := proto.Marshal(orig)
	if err != nil {
		t.Fatalf("序列化 SensorRegisterResponse 失败：%v", err)
	}
	var decoded pb.SensorRegisterResponse
	if err := proto.Unmarshal(wire, &decoded); err != nil {
		t.Fatalf("反序列化 SensorRegisterResponse 失败：%v", err)
	}
	if decoded.GetUpgradeSha256() != orig.UpgradeSha256 ||
		decoded.GetUpgradePlatform() != orig.UpgradePlatform ||
		!bytes.Equal(decoded.GetUpgradeSignature(), orig.UpgradeSignature) {
		t.Fatalf("编解码往返不一致：got=%+v want=%+v", &decoded, orig)
	}
}

// 缓存未过期直接命中内存快照（不触库），过期后重新查库（无 DB 时返回空）。
func TestSensorAssetIPIndexCache(t *testing.T) {
	id := uuid.New()
	s := &SensorServer{assetCacheTTL: 50 * time.Millisecond}
	s.assets.at = time.Now()
	s.assets.byIP = map[string]*uuid.UUID{"10.0.0.5": &id}
	s.assets.byOS = map[string]string{"10.0.0.5": "linux"}

	byIP, byOS, err := s.assetIPIndex(context.Background())
	if err != nil {
		t.Fatalf("命中缓存不应报错：%v", err)
	}
	if byIP["10.0.0.5"] != &id || byOS["10.0.0.5"] != "linux" {
		t.Fatalf("未命中内存缓存：byIP=%v byOS=%v", byIP, byOS)
	}

	// 过期后走查库分支（DB=nil 返回 nil）
	s.assets.at = time.Now().Add(-time.Second)
	byIP, byOS, err = s.assetIPIndex(context.Background())
	if err != nil || byIP != nil || byOS != nil {
		t.Fatalf("缓存过期且无 DB 应返回 nil：byIP=%v byOS=%v err=%v", byIP, byOS, err)
	}
}

type captureBus struct{ got []ingest.Envelope }

func (b *captureBus) Publish(_ context.Context, e ingest.Envelope) error {
	b.got = append(b.got, e)
	return nil
}
func (b *captureBus) Ready() bool  { return true }
func (b *captureBus) Close() error { return nil }

// 探针上报的会话带 NUL：入队前要剥掉，否则 jsonb 报 22P05，整批反复重投卡死分片；事件 ID 按清洗后的内容算
func TestSensorFlowRawIsSanitized(t *testing.T) {
	bus := &captureBus{}
	s := &SensorServer{Events: bus}
	f := &pb.FlowRecord{SrcIp: "10.0.0.5", DstIp: "8.8.8.8", SrcPort: 5353, DstPort: 53, Protocol: 17,
		StartUnixNs: 1, EndUnixNs: 2, DnsQuery: "evil\x00.example.com", HttpHost: "h\x00ost"}
	if err := s.enqueue(context.Background(), &pb.FlowBatch{SensorId: "sensor-1", Flows: []*pb.FlowRecord{f}}); err != nil {
		t.Fatal(err)
	}
	if len(bus.got) != 1 {
		t.Fatalf("应入队一条：%d", len(bus.got))
	}
	e := bus.got[0]
	if bytes.Contains(e.Raw, []byte(`\u0000`)) || !bytes.Contains(e.Raw, []byte(`"evil.example.com"`)) {
		t.Fatalf("NUL 应被剥掉：%s", e.Raw)
	}
	want := ingest.StableID("sensor-1", "1", "2", connTuple(f), string(e.Raw))
	if e.ID != want {
		t.Fatalf("事件 ID 应按清洗后的内容算：%s != %s", e.ID, want)
	}
}
