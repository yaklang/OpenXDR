package payload

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestBucketBoundaries(t *testing.T) {
	cases := []struct {
		in   int64
		want string
	}{
		{0, "0"}, {1, "1"}, {2, "2-10"}, {10, "2-10"}, {11, "11-100"}, {100, "11-100"},
		{101, "101-1000"}, {1000, "101-1000"}, {1001, "1001-10000"}, {10000, "1001-10000"}, {10001, "10001+"},
	}
	for _, c := range cases {
		if got := BucketCount(c.in); got != c.want {
			t.Errorf("BucketCount(%d) = %q, want %q", c.in, got, c.want)
		}
	}
	if BucketMs(50) != "<100" || BucketMs(100) != "100-500" || BucketMs(300000) != ">=300000" {
		t.Error("BucketMs 边界不对")
	}
	if BucketTokens(999) != "<1k" || BucketTokens(1000) != "1k-10k" || BucketTokens(1_000_000) != ">=1M" {
		t.Error("BucketTokens 边界不对")
	}
	if BucketConfidence(0) != "0-20" || BucketConfidence(81) != "81-100" || BucketConfidence(100) != "81-100" {
		t.Error("BucketConfidence 边界不对")
	}
	if BucketRatio(0) != "0" || BucketRatio(100) != "100%" || BucketRatio(99.9) != "91-99%" || BucketRatio(50) != "11-50%" {
		t.Error("BucketRatio 边界不对")
	}
	if got := Percentile([]float64{1, 2, 3, 4}, 0.5); got != 2.5 {
		t.Errorf("Percentile p50 = %v, want 2.5", got)
	}
	if got := Mean([]float64{2, 4}); got != 3 {
		t.Errorf("Mean = %v, want 3", got)
	}
}

func TestPseudonymizerStableAndNormalized(t *testing.T) {
	a := NewPseudonymizer([]byte("0123456789abcdef0123456789abcdef"))
	b := NewPseudonymizer([]byte("fedcba9876543210fedcba9876543210"))
	h1 := a.Host("Web01.Corp.Example.COM.")
	h2 := a.Host("web01.corp.example.com")
	if h1 != h2 {
		t.Errorf("主机名规范化不一致: %q vs %q", h1, h2)
	}
	if !strings.HasPrefix(h1, "<host#") || len(h1) != len("<host#")+16+1 {
		t.Errorf("主机令牌格式不对: %q", h1)
	}
	if a.Host("web01.corp.example.com") == b.Host("web01.corp.example.com") {
		t.Error("不同盐应产生不同令牌")
	}
	if a.User("CORP\\Alice") != a.User("alice") {
		t.Error("用户名应去域前缀并小写")
	}
	if a.IP("2001:0db8::1") != a.IP("2001:db8::1") {
		t.Error("IPv6 应规范化")
	}
	if got := a.IP("10.0.0.5/24"); !strings.HasPrefix(got, "<ip#") || !strings.HasSuffix(got, ">/24") {
		t.Errorf("CIDR 令牌应保留前缀: %q", got)
	}
	if a.Path(`C:\Users\Alice\x.txt`) == a.Path(`C:\Users\Alice\y.txt`) {
		t.Error("不同路径应产生不同令牌")
	}
	if !strings.HasPrefix(a.Path("/home/alice/.ssh/authorized_keys"), "<path#") {
		t.Error("路径令牌格式不对")
	}
	if !strings.HasPrefix(a.Email("Alice@Example.com"), "<email#") {
		t.Error("邮箱令牌格式不对")
	}
	if !strings.HasPrefix(a.SID("S-1-5-21-100-200-300-1001"), "<sid#") {
		t.Error("SID 令牌格式不对")
	}
	if !strings.HasPrefix(a.KeyFP("SHA256:abcdefghijklmnopqrstuvwxyz0123456789"), "<keyfp#") {
		t.Error("钥匙指纹令牌格式不对")
	}
}

func TestScrubTextRules(t *testing.T) {
	p := NewPseudonymizer([]byte("0123456789abcdef0123456789abcdef"))
	// 正例：每条规则至少一个
	cases := []struct {
		name string
		in   string
		want []string // 输出中应出现的片段
		deny []string // 输出中不应出现的原文
	}{
		{"url_userinfo", "https://user:s3cret@git.example.com/repo.git", []string{"user:***@"}, []string{"s3cret", "git.example.com"}},
		{"token_prefix", "ghp_abcdefghijklmnopqrstuvwxyz123456", []string{"ghp_***"}, []string{"abcdefghijklmnopqrstuvwxyz123456"}},
		{"akia", "AKIAIOSFODNN7EXAMPLE", []string{"AKIA***"}, []string{"IOSFODNN7EXAMPLE"}},
		{"long_opt", "tool --password=Hunter2 run", []string{"--password=[REDACTED]"}, []string{"Hunter2"}},
		{"pem", "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----", []string{"[REDACTED]"}, []string{"MIIEow"}},
		{"auth_header", "Authorization: Bearer abcdefghijklmnopqrstuvwxyz", []string{"[REDACTED]"}, []string{"abcdefghijklmnopqrstuvwxyz"}},
		{"kv_secret", "DB_PASS=hunter2 password=abc 密码：芝麻开门", []string{"[REDACTED]"}, []string{"hunter2", "芝麻开门"}},
		{"mysql_pass", "mysql -uroot -pTopSecret db", []string{"-p[REDACTED]"}, []string{"TopSecret"}},
		{"crypt", "root:$6$salt$hashhashhashhash", []string{"[REDACTED]"}, []string{"$6$salt$"}},
		{"jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", []string{"<jwt#"}, []string{"eyJhbGciOiJIUzI1NiJ9"}},
		{"uuid", "incident 6d1e4a2c-1b2c-4d5e-8f90-123456789abc", []string{"<uuid#"}, []string{"6d1e4a2c-1b2c-4d5e-8f90-123456789abc"}},
		{"email", "mail alice@example.com now", []string{"<email#"}, []string{"alice@example.com"}},
		{"ipv4", "from 10.20.30.40 port 22", []string{"<ip#"}, []string{"10.20.30.40"}},
		{"ipv6", "peer 2001:db8::1:2", []string{"<ip#"}, []string{"2001:db8::1:2"}},
		{"url", "GET https://api.example.com/v1/users?page=1&size=2", []string{"https://<host#", "?n=2"}, []string{"api.example.com", "/v1/users"}},
		{"fqdn", "connect api.example.com", []string{"<host#", ".com"}, []string{"api.example.com"}},
		{"sshd_user", "sshd: alice@pts/0", []string{"sshd: <user#", "@pts/0"}, []string{"alice@"}},
		{"user_at_host", "login bob@web01", []string{"<user#", "@<host#"}, []string{"bob@web01"}},
		{"sid", "S-1-5-21-100-200-300-1001", []string{"<sid#"}, []string{"S-1-5-21-100-200-300-1001"}},
		{"domain_user", "CORP\\alice", []string{"<domain#", "<user#"}, []string{"CORP\\alice"}},
		{"path", "open /home/alice/.ssh/authorized_keys", []string{"<path#"}, []string{"/home/alice/.ssh/authorized_keys"}},
		{"mac", "mac 00:1A:2B:3C:4D:5E", []string{"<mac#"}, []string{"00:1A:2B:3C:4D:5E"}},
		{"sha256", "hash 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", []string{"<hash#"}, []string{"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"}},
		{"keyfp", "SHA256:abcdefghijklmnopqrstuvwxyz0123456789", []string{"<keyfp#"}, []string{"SHA256:abcdefghijklmnopqrstuvwxyz0123456789"}},
		{"high_entropy", "token aB3dE5fG7hI9jK1lM2nO4pQ6rS8tU0vW", []string{"<token#"}, []string{"aB3dE5fG7hI9jK1lM2nO4pQ6rS8tU0vW"}},
	}
	for _, c := range cases {
		got, changed := ScrubText(c.in, p)
		if !changed {
			t.Errorf("%s: 未发生替换: %q", c.name, got)
		}
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: 输出缺少 %q: %q", c.name, w, got)
			}
		}
		for _, d := range c.deny {
			if strings.Contains(got, d) {
				t.Errorf("%s: 输出仍含原文 %q: %q", c.name, d, got)
			}
		}
		if hits := SelfScan(got); len(hits) > 0 {
			t.Errorf("%s: 清洗后仍命中自检 %v: %q", c.name, hits, got)
		}
	}

	// 反例：不应误伤
	for _, in := range []string{"version 1.2.3.4", "upgraded to v1.2.3.4", "/usr/bin/ls -la", "exit code 0", "count 12345", "path /etc/hosts"} {
		got, _ := ScrubText(in, p)
		if hits := SelfScan(got); len(hits) > 0 {
			t.Errorf("反例 %q 清洗后命中自检 %v: %q", in, hits, got)
		}
	}
}

func TestKnownUsersAndLongPath(t *testing.T) {
	p := NewPseudonymizer([]byte("0123456789abcdef0123456789abcdef"))
	// 注入已知用户名后，自由文本里的裸用户名替换为 user 令牌
	p.SetKnownUsers([]string{"Alice", "bob", "x"})
	if got := p.KnownUsers(); len(got) != 2 || got[0] != "alice" {
		t.Fatalf("KnownUsers 应去重、小写、忽略过短项: %v", got)
	}
	got, changed := ScrubText("user Alice logged in; bob@web01; root logged in", p)
	if !changed || strings.Contains(strings.ToLower(got), "alice") || strings.Contains(strings.ToLower(got), "bob") {
		t.Fatalf("裸用户名未替换: %q", got)
	}
	if !strings.Contains(got, p.User("alice")) || !strings.Contains(got, p.User("bob")) {
		t.Fatalf("应生成 user 令牌: %q", got)
	}
	// 整词边界：alice2 / malice 不应被当作 alice 替换
	got2, _ := ScrubText("alice2 and malice", p)
	if strings.Contains(got2, "<user#") {
		t.Fatalf("非整词不应替换: %q", got2)
	}
	// 未注入已知用户名时原样保留（不误伤常见英文词）
	got3, _ := ScrubText("user alice logged in", NewPseudonymizer(nil))
	if got3 != "user alice logged in" {
		t.Fatalf("未注入用户名时不应替换: %q", got3)
	}
	// 长路径走 path 规则而非高熵 token，与结构化样本同令牌
	longPath := "/home/alice/bin/myworker"
	got4, _ := ScrubText("exe "+longPath, p)
	if !strings.Contains(got4, p.Path(longPath)) || strings.Contains(got4, "<token#") {
		t.Fatalf("长路径应得到 <path#hex>: %q", got4)
	}
}

func TestSelfScanDetectsResiduals(t *testing.T) {
	cases := map[string]string{
		"private_key":  "-----BEGIN RSA PRIVATE KEY----- abc",
		"token_prefix": "ghp_abcdefghijklmnop1234",
		"ipv4":         "src 192.168.1.20",
		"email":        "alice@example.com",
		"home_path":    "opened /home/alice/notes.txt",
		"kv_secret":    "password=plaintext",
		"fqdn":         "host api.example.com",
		"sid":          "S-1-5-21-100-200-300-1001",
		"uuid":         "6d1e4a2c-1b2c-4d5e-8f90-123456789abc",
	}
	for want, in := range cases {
		hits := SelfScan(in)
		found := false
		for _, h := range hits {
			if h == want {
				found = true
			}
		}
		if !found {
			t.Errorf("SelfScan(%q) = %v，应包含 %s", in, hits, want)
		}
	}
	if hits := SelfScan("version 1.2.3.4 password=*** user=<user#0123456789abcdef>"); len(hits) > 0 {
		t.Errorf("安全文本不应命中自检: %v", hits)
	}
}

// canary 构造含全部敏感实体的文本，验证清洗 + 序列化后原文一个都不出现，且自检通过。
func TestCanaryNoLeak(t *testing.T) {
	p := NewPseudonymizer([]byte("0123456789abcdef0123456789abcdef"))
	secretText := strings.Join([]string{
		"host web-prod-01.corp.example.com user CORP\\Alice ip 10.20.30.40 ip6 2001:db8::9",
		"mail alice@example.com path /home/alice/.ssh/id_rsa sid S-1-5-21-100-200-300-1001",
		"key AKIAIOSFODNN7EXAMPLE token ghp_abcdefghijklmnopqrstuvwxyz123456 jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
		"password=Hunter2 mysql -uroot -pTopSecret sshpass -p SecretPass ssh root@10.0.0.9",
	}, "\n")
	scrubbed, _ := ScrubText(secretText, p)
	if hits := SelfScan(scrubbed); len(hits) > 0 {
		t.Fatalf("金丝雀清洗后命中自检 %v: %q", hits, scrubbed)
	}
	secrets := []string{
		"web-prod-01", "Alice", "10.20.30.40", "2001:db8::9", "alice@example.com", "/home/alice",
		"S-1-5-21-100-200-300-1001", "AKIAIOSFODNN7EXAMPLE", "ghp_abcdefghijklmnopqrstuvwxyz123456",
		"eyJhbGciOiJIUzI1NiJ9", "Hunter2", "TopSecret", "SecretPass", "10.0.0.9",
	}
	for _, s := range secrets {
		if strings.Contains(scrubbed, s) {
			t.Errorf("清洗后仍含原文 %q: %q", s, scrubbed)
		}
	}

	// 整包金丝雀：把清洗结果放进各文本样本，序列化后不应出现原文与盐
	pl := samplePayload()
	pl.Tiers.TextSamples = &TextSamplesTier{
		AlertText: []AlertText{{Day: "2026-12-16", RuleID: "r-1", Severity: 3, DetailScrubbed: scrubbed}},
		EventRaw:  []EventRaw{{Day: "2026-12-16", ClassUID: 1007, Source: "agent", RawScrubbed: scrubbed}},
	}
	raw, err := json.Marshal(pl)
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	for _, s := range append(secrets, "0123456789abcdef0123456789abcdef") {
		if strings.Contains(body, s) {
			t.Errorf("整包序列化后仍含 %q", s)
		}
	}
	if errs := Validate(pl, []byte("0123456789abcdef0123456789abcdef")); len(errs) > 0 {
		t.Errorf("示例载荷校验失败: %v", errs)
	}
}

func samplePayload() *Payload {
	return &Payload{
		SchemaVersion: SchemaVersion,
		BatchID:       "6d1e4a2c-1b2c-4d5e-8f90-123456789abc",
		InstallID:     "11111111-2222-4333-8444-555555555555",
		SentAt:        mustTime("2026-12-17T00:05:00Z"),
		Window:        Window{From: "2026-12-16", To: "2026-12-16"},
		Server: Server{
			Version: "v0.7.0", Build: "release", Commit: "ce366642", GoVersion: "go1.26.9", OS: "linux", Arch: "amd64",
			Deployment: Deployment{Mode: "standalone", QueueShards: 32},
		},
		Consent:   Consent{Version: 1, Tiers: []string{TierProfile, TierDetection, TierTextSamples}, GrantedAt: "2026-12-01T08:00:00Z", GrantedByRole: "admin"},
		Pseudonym: Pseudonym{SaltVersion: 1},
		Tiers: TiersPayload{
			Profile: &ProfileTier{
				Features:  ProfileFeatures{ResponseEnabled: true, ContainmentEnabled: true, ContainmentScope: "production", AITriage: true, AIChat: true},
				Inventory: ProfileInventory{AssetsTotal: "11-100", AgentVersions: map[string]string{"v0.7.0": "11-100"}},
				Rules:     ProfileRules{BuiltinTotal: 128, BuiltinEnabled: 126},
				Scale:     ProfileScale{EventsPerDay: "1001-10000"},
				AI:        ProfileAI{TriageModel: "deepseek-v4.1-flash-1214-w4a8"},
			},
			Detection: &DetectionTier{
				Funnel: []FunnelRow{{Day: "2026-12-16", Events: "1001-10000"}},
				Rules:  []RuleRow{{Day: "2026-12-16", RuleID: "r-1", RuleKind: "builtin", Severity: 3}},
			},
		},
		Stats: Stats{Bytes: 100},
	}
}

func mustTime(s string) time.Time {
	tt, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return tt
}

// 短主机名没有 TLD，FQDN 规则认不出；注入资产主机名后整词替换为 host 令牌，且先于用户名替换。
func TestKnownHosts(t *testing.T) {
	p := NewPseudonymizer([]byte("0123456789abcdef0123456789abcdef"))
	p.SetKnownHosts([]string{"zachary-dev", "WIN-DC01"})
	p.SetKnownUsers([]string{"zachary"})
	got, changed := ScrubText("可疑登录 @ zachary-dev，随后 zachary 横向到 win-dc01", p)
	if !changed || strings.Contains(strings.ToLower(got), "zachary") || strings.Contains(strings.ToLower(got), "dc01") {
		t.Fatalf("短主机名或用户名未替换: %q", got)
	}
	if !strings.Contains(got, p.Host("zachary-dev")) || !strings.Contains(got, p.Host("win-dc01")) || !strings.Contains(got, p.User("zachary")) {
		t.Fatalf("应生成 host 与 user 令牌: %q", got)
	}
}

// 审查实测漏过的写法：无分隔符口令、UNC 路径、手机号、身份证号、不在旧后缀表里的内网域名。
func TestScrubGaps(t *testing.T) {
	p := NewPseudonymizer([]byte("0123456789abcdef0123456789abcdef"))
	leaks := map[string][]string{
		"密码是Hunter2 口令 Hunter3":                         {"Hunter2", "Hunter3"},
		"login with password Hunter2! ok":               {"Hunter2"},
		"password is S3cret":                            {"S3cret"},
		`copy \\fileserver\share\财务\工资.xlsx done`:       {"fileserver", "财务", "工资"},
		`{"path":"\\\\fileserver\\share\\财务\\工资.xlsx"}`: {"fileserver", "财务", "工资"},
		"手机13812345678，备用 +86 13912345678":              {"13812345678", "13912345678"},
		"身份证 110101199003074518 已核验":                    {"110101199003074518"},
		"连 db.svc、node1.openxdr.test 与 nas.intra 失败":    {"db", "openxdr", "nas"},
	}
	for in, secrets := range leaks {
		got, _ := ScrubText(in, p)
		for _, sec := range secrets {
			if strings.Contains(got, sec) {
				t.Errorf("ScrubText(%q) = %q，仍含 %q", in, got, sec)
			}
		}
		if hits := SelfScan(got); len(hits) > 0 {
			t.Errorf("清洗后自检仍命中 %v: %q", hits, got)
		}
		if hits := SelfScan(in); len(hits) == 0 {
			t.Errorf("原文应被自检拦下: %q", in)
		}
	}
	// 普通日志词不当口令删；JSON 里翻倍的注册表 / 盘符路径不是 UNC
	for _, in := range []string{"Failed password for root", "密码错误", "密码 错误，请重试", "password authentication failed", `{"path":"HKLM\\Software\\Run"}`} {
		if got, _ := ScrubText(in, p); got != in || len(SelfScan(got)) > 0 {
			t.Errorf("不应替换或被自检拦下: %q → %q %v", in, got, SelfScan(got))
		}
	}
}
