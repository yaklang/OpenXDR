package av

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const tlsh70 = "13112457711447441447344c33ccdc7fdfdcc73011110011107051034404110dcccdc0"

func validRaw(t *testing.T, extra string) []byte {
	t.Helper()
	return []byte(`{"eventId":"e-1","timestamp":"2026-10-21T10:20:30.123+08:00","engine":"clamav","verdict":"malicious","signature":"Eicar-Test-Signature","file":{"path":"/tmp/eicar.com","sha256":"` + strings.Repeat("A", 64) + `","sha1":"` + strings.Repeat("B", 40) + `","md5":"` + strings.Repeat("C", 32) + `","tlsh":"T1` + strings.ToUpper(tlsh70) + `","size":68},"asset":{"hostname":"host-1","ip":"2001:0db8::1"},"scanner":"agent-1","detail":"命中特征"` + extra + `}`)
}

func TestParseAndNormalize(t *testing.T) {
	ev, err := Parse(validRaw(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	if ev.Time.Location() != time.UTC || ev.Time.UTC().Format(time.RFC3339) != "2026-10-21T02:20:30Z" {
		t.Fatalf("时间未 UTC 化: %v", ev.Time)
	}
	if ev.File.SHA256 != strings.Repeat("a", 64) || ev.File.SHA1 != strings.Repeat("b", 40) || ev.File.MD5 != strings.Repeat("c", 32) {
		t.Fatalf("哈希未小写归一: %+v", ev.File)
	}
	if ev.File.TLSH != tlsh70 {
		t.Fatalf("TLSH 未剥离 T1 并小写: %q", ev.File.TLSH)
	}
	if ev.Asset.IP != "2001:db8::1" {
		t.Fatalf("IPv6 未压缩归一: %q", ev.Asset.IP)
	}
	if ev.RuleID() != "av:clamav:eicar-test-signature" || ev.Severity() != 4 || ev.Clean() {
		t.Fatalf("规则与级别映射错误: %s %d", ev.RuleID(), ev.Severity())
	}
	if ev.AssetKey() != "host-1" {
		t.Fatalf("AssetKey 应优先主机名: %q", ev.AssetKey())
	}
	if ev.CanonicalID() != "e-1" {
		t.Fatalf("CanonicalID 应优先 eventId: %q", ev.CanonicalID())
	}
	// 规范化 JSON 只保留声明字段，且可重新解析（消费侧反解 raw）。
	var obj map[string]any
	if err := json.Unmarshal(ev.Raw, &obj); err != nil {
		t.Fatal(err)
	}
	if obj["platform_command"] != nil {
		t.Fatal("不应保留未知字段")
	}
	again, err := Parse(ev.Raw)
	if err != nil {
		t.Fatal(err)
	}
	if again.Time != ev.Time || again.RuleID() != ev.RuleID() || again.CanonicalID() != ev.CanonicalID() {
		t.Fatalf("规范化 JSON 应可稳定反解: %+v", again)
	}
}

func TestParseValidation(t *testing.T) {
	base := `{"timestamp":"2026-10-21T10:20:30Z","engine":"yara","verdict":"suspicious","signature":"s","file":{"path":"/a"}}`
	for _, raw := range []string{
		``,
		`not json`,
		`{"timestamp":"2026-10-21T10:20:30","engine":"yara","verdict":"suspicious","file":{"path":"/a"}}`,
		`{"timestamp":"2026-10-21T10:20:30Z","engine":"ClamAV","verdict":"suspicious","file":{"path":"/a"}}`,
		`{"timestamp":"2026-10-21T10:20:30Z","engine":"yara","verdict":"bad","file":{"path":"/a"}}`,
		`{"timestamp":"2026-10-21T10:20:30Z","engine":"yara","verdict":"clean","file":{}}`,
		`{"timestamp":"2026-10-21T10:20:30Z","engine":"yara","verdict":"clean","file":{"sha256":"abc"}}`,
		`{"timestamp":"2026-10-21T10:20:30Z","engine":"yara","verdict":"clean","file":{"path":"/a\nb"}}`,
		`{"timestamp":"2026-10-21T10:20:30Z","engine":"yara","verdict":"clean","file":{"path":"/a","tlsh":"deadbeef"}}`,
		`{"timestamp":"2026-10-21T10:20:30Z","engine":"yara","verdict":"clean","file":{"path":"/a","size":-1}}`,
		`{"timestamp":"2026-10-21T10:20:30Z","engine":"yara","verdict":"clean","file":{"path":"/a"},"asset":{"ip":"::ffff:1.2.3.4%eth0"}}`,
		`{"timestamp":"2026-10-21T10:20:30Z","engine":"yara","verdict":"clean","file":{"path":"/a"},"asset":{"hostname":"bad host"}}`,
		`{"timestamp":"2026-10-21T10:20:30Z","engine":"yara","verdict":"clean","file":{"path":"/a"},"detail":"` + strings.Repeat("x", 4001) + `"}`,
		`{"timestamp":"2026-10-21T10:20:30Z","engine":"yara","verdict":"clean","signature":"` + strings.Repeat("x", 257) + `","file":{"path":"/a"}}`,
	} {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("应拒绝: %s", raw)
		}
	}
	if _, err := Parse([]byte(base)); err != nil {
		t.Fatalf("基准合法报文被拒绝: %v", err)
	}
}

func TestRuleIDAndKeys(t *testing.T) {
	ev := Event{Engine: "ClamAV", VerdictName: "suspicious", Signature: "  Sig:With:Colon  ", Asset: Asset{IP: "10.0.0.1"}, File: File{Path: "/x"}}
	if ev.RuleID() != "av:clamav:sig:with:colon" {
		t.Fatalf("RuleID 小写且保留冒号: %q", ev.RuleID())
	}
	if ev.Severity() != 3 || ev.AssetKey() != "10.0.0.1" {
		t.Fatalf("severity/asset key 错误: %d %q", ev.Severity(), ev.AssetKey())
	}
	empty := Event{Engine: "yara", VerdictName: "clean", File: File{Path: "/x"}}
	if empty.RuleID() != "av:yara:unknown" || empty.Severity() != 1 || !empty.Clean() || empty.AssetKey() != "/x" {
		t.Fatalf("空签名/clean 映射错误: %s %d %q", empty.RuleID(), empty.Severity(), empty.AssetKey())
	}
	noID := Event{Timestamp: "t", Engine: "yara", VerdictName: "clean", File: File{Path: "/x"}}
	same := Event{Timestamp: "t", Engine: "yara", VerdictName: "clean", File: File{Path: "/x"}}
	if noID.CanonicalID() == "" || noID.CanonicalID() != same.CanonicalID() {
		t.Fatal("CanonicalID 应确定")
	}
}

func TestAccept(t *testing.T) {
	ok := false
	origin := Origin{IntegrationID: [16]byte{2}, Observer: "integ", GroupID: [16]byte{1}}
	req := validRaw(t, "")
	w := httptest.NewRecorder()
	Accept(w, httptest.NewRequest("POST", "/", strings.NewReader(string(req))), origin, func(_ context.Context, o Origin, e Event) error {
		ok = true
		if o.Observer != "integ" || o.Received.IsZero() {
			t.Fatal("来源未由服务端补全")
		}
		return nil
	}, func(status int, msg string) { t.Fatalf("不应失败: %d %s", status, msg) })
	if !ok || w.Code != 202 {
		t.Fatalf("成功应 202: %d", w.Code)
	}
	// 超限与坏报文映射到 413 / 400，publish 失败映射到 503。
	for _, c := range []struct {
		body string
		code int
	}{
		{strings.Repeat("x", MaxEventBytes+1), 413},
		{`{}`, 400},
	} {
		w := httptest.NewRecorder()
		Accept(w, httptest.NewRequest("POST", "/", strings.NewReader(c.body)), origin, func(context.Context, Origin, Event) error { return nil },
			func(status int, msg string) { w.WriteHeader(status) })
		if w.Code != c.code {
			t.Errorf("body 长度 %d: 期望 %d 得到 %d", len(c.body), c.code, w.Code)
		}
	}
}
