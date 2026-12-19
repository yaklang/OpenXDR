package upload

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"openxdr/server/internal/telemetry/payload"
)

func TestNormalizeTiers(t *testing.T) {
	got, err := normalizeTiers([]string{"text_samples", "profile", "profile", "ai_usage"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"profile", "ai_usage", "text_samples"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("层顺序/去重不对: got %v want %v", got, want)
	}
	if _, err := normalizeTiers([]string{"bogus"}); err == nil {
		t.Fatal("未知层应报错")
	}
	empty, err := normalizeTiers(nil)
	if err != nil || len(empty) != 0 {
		t.Fatalf("空层应返回空切片: %v %v", empty, err)
	}
}

func TestValidateEndpoint(t *testing.T) {
	ok := []string{"", "http://127.0.0.1:8090/v1/batches", "https://telemetry.openxdr.dev/v1/batches", "https://example.com:8443/x"}
	for _, e := range ok {
		if err := validateEndpoint(e); err != nil {
			t.Errorf("合法地址 %q 被拒: %v", e, err)
		}
	}
	bad := []string{"ftp://example.com", "example.com/v1", "http://", "http://169.254.169.254/latest", "http://100.100.100.200/", "https://metadata.google.internal/x", "http://METADATA.GOOGLE.INTERNAL/"}
	for _, e := range bad {
		if err := validateEndpoint(e); err == nil {
			t.Errorf("非法地址 %q 应被拒", e)
		}
	}
}

func TestSettingsJSONShape(t *testing.T) {
	// 设置结构不得含未声明的盐字段到 View；Settings 内盐字段名为 saltSealed
	st := Settings{Enabled: true, Tiers: []string{"profile"}, SaltSealed: []byte{1, 2, 3}}
	raw := mustJSON(t, st)
	for _, want := range []string{`"enabled":true`, `"tiers":["profile"]`, `"saltSealed":"AQID"`} {
		if !strings.Contains(raw, want) {
			t.Errorf("Settings JSON 缺 %s: %s", want, raw)
		}
	}
	v := View{Enabled: true, Tiers: []string{"profile"}, TierDefs: payload.Tiers, DefaultEndpoint: testEndpoint}
	vraw := mustJSON(t, v)
	if strings.Contains(vraw, "salt") && strings.Contains(vraw, "AQID") {
		t.Errorf("View 不应包含盐: %s", vraw)
	}
	for _, key := range []string{`"tierDefs"`, `"defaultEndpoint"`, `"effectiveEndpoint"`, `"vaultAvailable"`, `"lockedByEnv"`} {
		if !strings.Contains(vraw, key) {
			t.Errorf("View JSON 缺 %s: %s", key, vraw)
		}
	}
}

func TestStoreEffectiveEndpoint(t *testing.T) {
	s := NewStore(nil, nil, "https://default.example/v1/batches/", false)
	if got := s.effectiveEndpoint(Settings{}); got != "https://default.example/v1/batches" {
		t.Fatalf("空设置应回落默认地址（去尾斜杠）: %q", got)
	}
	if got := s.effectiveEndpoint(Settings{Endpoint: "https://custom.example/v1/batches"}); got != "https://custom.example/v1/batches" {
		t.Fatalf("设置地址应优先: %q", got)
	}
	s2 := NewStore(nil, nil, "", true)
	if s2.defaultEndpoint != "" || s2.effectiveEndpoint(Settings{}) != "" || !s2.disabledByEnv {
		t.Fatalf("不内置接收地址，空默认地址保持为空，且锁定标记保留: %+v", s2)
	}
}

func TestNormalizeHelpers(t *testing.T) {
	cases := []struct{ in, want string }{
		{"lab", "lab"}, {"PRODUCTION", "production"}, {"core", "core"}, {"weird", ""},
	}
	for _, c := range cases {
		if got := normalizeAssetTier(c.in); got != c.want {
			t.Errorf("normalizeAssetTier(%q)=%q want %q", c.in, got, c.want)
		}
	}
	for _, c := range []struct{ in, want string }{
		{"Linux", "linux"}, {"windows", "windows"}, {"Windows 11", "windows"}, {"darwin", "other"}, {"", "other"},
	} {
		if got := normalizeOS(c.in); got != c.want {
			t.Errorf("normalizeOS(%q)=%q want %q", c.in, got, c.want)
		}
	}
	for _, c := range []struct{ in, want string }{
		{"dingtalk", "dingtalk"}, {"FEISHU", "feishu"}, {"", "generic"}, {"other", "generic"},
	} {
		if got := normalizeNotifyFormat(c.in); got != c.want {
			t.Errorf("normalizeNotifyFormat(%q)=%q want %q", c.in, got, c.want)
		}
	}
}

func TestHardDenyCode(t *testing.T) {
	cases := []struct{ detail, want string }{
		{"这条命令属于平台硬拒绝的操作（删除系统目录、数据或备份），不执行也不送审计", "delete_system_data"},
		{"这条命令属于平台硬拒绝的操作（停止或卸载 OpenXDR agent），不执行也不送审计", "stop_agent"},
		{"这条命令属于平台硬拒绝的操作（关机或重启），不执行也不送审计", "shutdown"},
		{"这条命令属于平台硬拒绝的操作（清空日志、命令历史或审计），不执行也不送审计", "clear_logs"},
		{"这条命令属于平台硬拒绝的操作（清空防火墙规则），不执行也不送审计", "flush_firewall"},
		{"这条命令属于平台硬拒绝的操作（格式化或覆写磁盘），不执行也不送审计", "format_disk"},
		{"其他拒绝", "other"},
	}
	for _, c := range cases {
		if got := hardDenyCode(c.detail); got != c.want {
			t.Errorf("hardDenyCode(%q)=%q want %q", c.detail, got, c.want)
		}
	}
}

func TestClosureDetailParsing(t *testing.T) {
	approved, mechanism, rejected := parseClosureDetail("batch=1 approved=true mechanism=ai_review model=m1 decision={}")
	if !approved || mechanism != "ai_review" || rejected != "" {
		t.Fatalf("解析批准记录不对: %v %q %q", approved, mechanism, rejected)
	}
	approved, mechanism, rejected = parseClosureDetail("approved=false mechanism=ops_session model=m1 decision={} rejected=理由没有引用会话的钥匙事实编号")
	if approved || mechanism != "ops_session" || rejected != "理由没有引用会话的钥匙事实编号" {
		t.Fatalf("解析拒绝记录不对: %v %q %q", approved, mechanism, rejected)
	}
	if closurePreset(false, "ops_session", "triaged", "") != "ops_session" {
		t.Fatal("ops_session 机制应归 ops_session 预设")
	}
	if closurePreset(false, "ai_review", "triaged", "") != "default" {
		t.Fatal("拒绝应归 default 预设")
	}
	if closurePreset(true, "ai_review", "closed", "ai_review") != "contained" {
		t.Fatal("已遏制结案应归 contained 预设")
	}
	if closurePreset(true, "ai_review", "false_positive", "ai_review") != "benign" {
		t.Fatal("良性结案应归 benign 预设")
	}
	codes := map[string]string{
		"审计员未批准":               "not_approved",
		"材料没有原始事件":             "no_events",
		"提案来源链没有覆盖每个事件":        "basis_coverage",
		"理由为空":                 "empty_reason",
		"正面证据不足 20 字节":         "weak_evidence",
		"运维会话为空":               "ops_session_empty",
		"理由没有引用会话的钥匙事实编号":      "ops_key_ref_missing",
		"理由没有引用会话的运维意图编号":      "ops_intent_ref_missing",
		"理由没有引用高危主机 web 的事实编号": "benign_ref_missing",
		"未知": "other",
	}
	for reason, want := range codes {
		if got := closureRejectCode(reason); got != want {
			t.Errorf("closureRejectCode(%q)=%q want %q", reason, got, want)
		}
	}
}

func TestRuleHelpers(t *testing.T) {
	c := &collector{ps: payload.NewPseudonymizer([]byte("0123456789abcdef0123456789abcdef"))}
	cases := []struct{ id, want string }{
		{"intel:ip:1.2.3.4", "intel:ip"},
		{"intel:domain:evil.example.com", "intel:domain"},
		{"intel:hash:abc", "intel:hash"},
		{"suricata:1:2001", "suricata:1:2001"},
		{"temporal:abc", "temporal:abc"},
		{"xdr:beacon", "xdr:beacon"},
		{"11111111-2222-4333-8444-555555555555", "11111111-2222-4333-8444-555555555555"},
	}
	for _, tc := range cases {
		if got := c.normalizeRuleID(tc.id); got != tc.want {
			t.Errorf("normalizeRuleID(%q)=%q want %q", tc.id, got, tc.want)
		}
	}
	got := c.normalizeRuleID("my-custom-rule")
	if !strings.HasPrefix(got, "custom:") || len(got) != len("custom:")+16 {
		t.Fatalf("自定义规则应归一化为 custom:<16hex>: %q", got)
	}
	if got2 := c.normalizeRuleID("my-custom-rule"); got2 != got {
		t.Fatalf("自定义规则归一化应稳定: %q vs %q", got, got2)
	}
	if c.ruleKind("intel:ip:1.2.3.4") != "intel" || c.ruleKind("suricata:1:2") != "suricata" ||
		c.ruleKind("temporal:x") != "temporal" || c.ruleKind("xdr:beacon") != "synthetic" {
		t.Fatal("规则类别映射不对")
	}
}

func TestExitCodeAndCommandHead(t *testing.T) {
	c := &collector{ps: payload.NewPseudonymizer([]byte("0123456789abcdef0123456789abcdef"))}
	h := c.commandHead("/usr/bin/python3 -c 'print(1)' --force=yes -r")
	if h.Exe != "python3" || h.Argc != 4 || len(h.Flags) != 3 || h.Flags[0] != "-c" || h.Flags[1] != "--force" || h.Flags[2] != "-r" {
		t.Fatalf("commandHead 不对: %+v", h)
	}
	h2 := c.commandHead("mysecret-tool --a --a --b")
	if strings.Contains(h2.Exe, "mysecret") || h2.Exe == "" {
		t.Fatalf("非白名单可执行名应假名化: %+v", h2)
	}
	if len(h2.Flags) != 2 {
		t.Fatalf("选项应去重: %v", h2.Flags)
	}
	if exitCodeBucket(sqlNullInt(0)) != "0" || exitCodeBucket(sqlNullInt(7)) != "nonzero" || exitCodeBucket(sqlNullIntValid(false)) != "none" {
		t.Fatal("exitCodeBucket 不对")
	}
}

func TestSampleHelpers(t *testing.T) {
	if got := payload.BucketCount(0); got != "0" {
		t.Fatalf("BucketCount(0)=%q", got)
	}
	// 组内 5 条抽 2 条，权重 2.5
	if w := weightFor(5, 2); w != 2.5 {
		t.Fatalf("weightFor(5,2)=%v", w)
	}
	if w := weightFor(1, 1); w != 1 {
		t.Fatalf("weightFor(1,1)=%v", w)
	}
	if w := weightFor(10, 0); w != 0 {
		t.Fatalf("weightFor(10,0)=%v", w)
	}
	// 权重保留 2 位
	if w := weightFor(10, 3); w != 3.33 {
		t.Fatalf("weightFor(10,3)=%v", w)
	}
}

func TestTrimEventRawWhitelist(t *testing.T) {
	raw := map[string]any{
		"activity_id": 1,
		"file":        map[string]any{"path": "/etc/passwd", "extra": "drop"},
		"process":     map[string]any{"name": "bash", "pid": 42},
		"secret":      "top-secret",
	}
	out := trimEventRaw(1001, raw, payload.NewPseudonymizer(nil))
	if _, ok := out["secret"]; ok {
		t.Fatalf("不在白名单的键应丢弃: %v", out)
	}
	if _, ok := out["activity_id"]; !ok {
		t.Fatalf("activity_id 应保留: %v", out)
	}
	file, _ := out["file"].(map[string]any)
	if file == nil {
		t.Fatalf("file 应保留: %v", out)
	}
	if _, ok := file["extra"]; ok {
		t.Fatalf("file.extra 应丢弃: %v", file)
	}
	if got := file["path"]; got == "/etc/passwd" || !strings.Contains(got.(string), "<path#") {
		t.Fatalf("file.path 应被清洗为路径令牌: %v", got)
	}
	proc, _ := out["process"].(map[string]any)
	if _, ok := proc["pid"]; ok {
		t.Fatalf("1001 白名单 process 只留 name: %v", proc)
	}
}

func TestTrimEventRawProcessClass(t *testing.T) {
	raw := map[string]any{
		"activity_id": 1,
		"process": map[string]any{
			"pid": 42, "name": "bash", "cmd_line": "bash -c 'curl http://x'",
			"file":           map[string]any{"path": "/usr/bin/bash", "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
			"parent_process": map[string]any{"pid": 1, "name": "systemd"},
		},
		"container":        map[string]any{"runtime": "docker", "name": "web"},
		"login_session":    map[string]any{"user": "alice", "src_ip": "10.0.0.1", "key_fp": "SHA256:abc"},
		"platform_command": map[string]any{"uid": "u-1"},
		"extra":            "drop",
	}
	out := trimEventRaw(1007, raw, payload.NewPseudonymizer(nil))
	if _, ok := out["extra"]; ok {
		t.Fatalf("extra 应丢弃")
	}
	proc := out["process"].(map[string]any)
	if _, ok := proc["pid"]; !ok {
		t.Fatalf("1007 白名单应保留 pid")
	}
	if parent, ok := proc["parent_process"].(map[string]any); !ok || parent["pid"] == nil {
		t.Fatalf("parent_process 应保留 pid: %v", proc)
	}
	ls := out["login_session"].(map[string]any)
	if v, _ := ls["user"].(string); !strings.Contains(v, "<user#") {
		t.Fatalf("login_session.user 应假名化: %v", ls)
	}
	if v, _ := ls["src_ip"].(string); !strings.Contains(v, "<ip#") {
		t.Fatalf("login_session.src_ip 应假名化: %v", ls)
	}
}

func TestMatchedFields(t *testing.T) {
	raw := map[string]any{
		"process": map[string]any{}, "file": map[string]any{}, "query": map[string]any{},
		"user": map[string]any{}, "container": map[string]any{}, "dst_endpoint": map[string]any{},
		"unknown": true,
	}
	got := matchedFields(raw)
	want := []string{"auth", "container", "dns", "file", "network", "process"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("matchedFields=%v want %v", got, want)
	}
	// 最多 8 个
	many := map[string]any{}
	for k := range fieldKeyMap {
		many[k] = 1
	}
	if got := matchedFields(many); len(got) > 8 {
		t.Fatalf("matchedFields 应最多 8 个: %v", got)
	}
}

func TestIPScopeAndTLD(t *testing.T) {
	for in, want := range map[string]string{
		"10.0.0.1": "private", "192.168.1.1": "private", "127.0.0.1": "loopback",
		"169.254.1.1": "linklocal", "224.0.0.1": "multicast", "100.64.0.1": "cgnat",
		"8.8.8.8": "public", "2001:db8::1": "public", "not-an-ip": "",
	} {
		if got := ipScope(in); got != want {
			t.Errorf("ipScope(%q)=%q want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{
		"example.com": "com", "a.b.co.uk": "uk", "host.internal": "internal",
		"foo.xyz": "xyz", "foo.xn--fiqs8s": "xn--fiqs8s", "foo.unknownzz": "other", "localhost": "other", "": "",
	} {
		if got := hostTLD(in); got != want {
			t.Errorf("hostTLD(%q)=%q want %q", in, got, want)
		}
	}
}

func TestCapabilityReasonKind(t *testing.T) {
	if capabilityReasonKind("") != "" {
		t.Fatal("空原因应返回空")
	}
	if capabilityReasonKind("持续 5 分钟收不到进程事件") != "silence" {
		t.Fatal("收不到事件应归 silence")
	}
	if capabilityReasonKind("通道活性检测判定静默") != "silence" {
		t.Fatal("活性/静默应归 silence")
	}
	if capabilityReasonKind("自检进程未看到") != "self_check" {
		t.Fatal("自检应归 self_check")
	}
	if capabilityReasonKind("其他原因") != "other" {
		t.Fatal("其余非空应归 other")
	}
}

func TestAccuracyKindOf(t *testing.T) {
	if accuracyKindOf("benign", "closed", "alice") != "missed" {
		t.Fatal("AI 判良性、人工结案应归 missed")
	}
	if accuracyKindOf("malicious", "false_positive", "alice") != "false_alarm" {
		t.Fatal("AI 判恶意、人工误报应归 false_alarm")
	}
	if accuracyKindOf("benign", "closed", "system") != "" {
		t.Fatal("系统结案不算独立人工")
	}
	if accuracyKindOf("benign", "closed", "") != "" {
		t.Fatal("无结案人不算")
	}
}

func TestErrSentinels(t *testing.T) {
	if !errors.Is(ErrDisabled, ErrDisabled) || !errors.Is(ErrNoVault, ErrNoVault) || !errors.Is(ErrLocked, ErrLocked) {
		t.Fatal("错误哨兵应可 errors.Is 比较")
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func sqlNullInt(v int64) sql.NullInt64     { return sql.NullInt64{Int64: v, Valid: true} }
func sqlNullIntValid(v bool) sql.NullInt64 { return sql.NullInt64{Valid: v} }

// testEndpoint 测试用接收地址：本机 1 号端口必然拒绝连接，上传快速失败。
const testEndpoint = "http://127.0.0.1:1/v1/batches"

// 选项只留名字：粘连的值（口令、地址、路径）一律丢掉，不像选项的跳过。
func TestFlagName(t *testing.T) {
	cases := map[string]string{
		"-pHunter2":                    "-p",
		"-h10.1.1.5":                   "-h",
		"-i/home/alice/.ssh/id_rsa":    "-i",
		"-EncodedCommand":              "-E",
		"--password=Hunter2":           "--password",
		"--user":                       "--user",
		"--token=abc/def":              "--token",
		"--a/b":                        "",
		"--":                           "",
		"-1":                           "",
		"-/etc/passwd":                 "",
		"--" + strings.Repeat("x", 31): "",
	}
	for in, want := range cases {
		if got := flagName(in); got != want {
			t.Errorf("flagName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIsMetadataHost(t *testing.T) {
	for host, want := range map[string]bool{
		"169.254.169.254":           true,
		"169.254.170.2":             true,
		"fd00:ec2::254":             true,
		"fe80::1":                   true,
		"100.100.100.200":           true,
		"metadata.google.internal":  true,
		"METADATA.GOOGLE.INTERNAL.": true,
		"::ffff:169.254.169.254":    true,
		"10.1.1.5":                  false,
		"telemetry.example.com":     false,
	} {
		if got := IsMetadataHost(host); got != want {
			t.Errorf("IsMetadataHost(%q) = %v, want %v", host, got, want)
		}
	}
	if validateEndpoint("http://[fd00:ec2::254]/v1/batches") == nil {
		t.Fatal("AWS IPv6 元数据地址应被拒绝")
	}
}
