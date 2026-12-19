package intel

import (
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
)

func parseFixture(t *testing.T, name string, parse func(io.Reader) ([]Entry, error)) []Entry {
	t.Helper()
	f, err := os.Open("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	entries, err := parse(f)
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

func TestParseFeeds(t *testing.T) {
	feodo := parseFixture(t, "feodo.txt", parseList)
	if len(feodo) != 5 || feodo[0] != (Entry{Kind: "ip", Value: "162.243.103.246"}) {
		t.Errorf("Feodo 应解析出 5 个 IP，实际 %v", feodo)
	}

	urlhaus := parseFixture(t, "urlhaus.txt", parseHostsFile)
	if len(urlhaus) == 0 || urlhaus[0].Kind != "domain" || urlhaus[0].Value != "123.ywxww.net" {
		t.Errorf("URLhaus 应解析出域名，实际 %v", urlhaus)
	}

	tf := parseFixture(t, "threatfox.csv", parseThreatFox)
	got := map[string]string{}
	for _, e := range tf {
		got[e.Kind+":"+e.Value] = e.Note
	}
	for _, want := range []string{
		"domain:fyumg68489.workers.dev",
		"ip:152.42.212.170",
		"hash:24f58f4db5552583f9be9d51b71cc9edcc3cdc8ea347528d36408bf1ed2ba56d",
		"ip:124.29.194.167",
	} {
		if _, ok := got[want]; !ok {
			t.Errorf("ThreatFox 缺少 %s，实际 %v", want, got)
		}
	}
	if _, ok := got["domain:r.88bravo.com"]; ok {
		t.Error("主机是域名的 URL 不应入库，挂在公共平台上会误伤")
	}
	if got["ip:152.42.212.170"] != "ThreatFox：Jackskid" {
		t.Errorf("应带上恶意软件家族作为备注，实际 %q", got["ip:152.42.212.170"])
	}
}

func TestParseAuto(t *testing.T) {
	in := "# 注释\n8.8.8.8\n1.2.3.4:443\n[2001:4860::1]:53\nEvil.Example.COM.\n44D88612FEA8A8F36DE82E1278ABB02F,eicar\n10.0.0.1\nhttp://x.example/a\n9.9.9.9;scanner\n"
	got, err := parseAuto(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	want := []Entry{{Kind: "ip", Value: "8.8.8.8"}, {Kind: "ip", Value: "1.2.3.4"}, {Kind: "ip", Value: "2001:4860::1"},
		{Kind: "domain", Value: "evil.example.com"}, {Kind: "hash", Value: "44d88612fea8a8f36de82e1278abb02f"}, {Kind: "ip", Value: "9.9.9.9"}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("通用清单解析不对：\n得到 %v\n期望 %v", got, want)
	}
}

func TestNormalize(t *testing.T) {
	cases := []struct {
		kind, value string
		ok          bool
		want        string
	}{
		{"ip", "8.8.8.8", true, "8.8.8.8"},
		{"ip", "10.66.1.3", false, ""},
		{"ip", "192.168.0.1", false, ""},
		{"ip", "127.0.0.1", false, ""},
		{"ip", "0.0.0.0", false, ""},
		{"ip", "100.64.0.0", false, ""},
		{"ip", "100.100.100.100", false, ""},
		{"ip", "100.127.255.255", false, ""},
		{"ip", "::ffff:100.64.0.1", false, ""},
		{"ip", "100.63.255.255", true, "100.63.255.255"},
		{"ip", "100.128.0.0", true, "100.128.0.0"},
		{"ip", "::ffff:1.2.3.4", true, "1.2.3.4"},
		{"domain", "Evil.Example.COM.", true, "evil.example.com"},
		{"domain", "localhost", false, ""},
		{"domain", "bad_domain.com", false, ""},
		{"domain", "1.2.3.4", false, ""},
		{"hash", "D41D8CD98F00B204E9800998ECF8427E", true, "d41d8cd98f00b204e9800998ecf8427e"},
		{"hash", "xyz", false, ""},
	}
	for _, c := range cases {
		e, ok := normalize(c.kind, c.value)
		if ok != c.ok || (ok && e.Value != c.want) {
			t.Errorf("normalize(%s, %q) = (%v, %v)，期望 (%q, %v)", c.kind, c.value, e, ok, c.want, c.ok)
		}
	}
}

func TestFeedEntriesDedupe(t *testing.T) {
	in := []Entry{{Kind: "ip", Value: "1.2.3.4", Note: "a"}, {Kind: "ip", Value: "1.2.3.4", Note: "b"}, {Kind: "domain", Value: "1.2.3.4"}}
	var collected feedEntries
	for _, e := range in {
		if err := collected.add(e); err != nil {
			t.Fatal(err)
		}
	}
	out := collected.entries
	if len(out) != 2 || out[0].Note != "a" {
		t.Errorf("同值只留第一条，实际 %v", out)
	}
}

// 认证导出是半年全量：只留最新一条往前 14 天内的，旧条目不占上限。
func TestParseThreatFoxRecentWindow(t *testing.T) {
	csv := strings.Join([]string{
		`"2026-11-01 00:00:00", "1", "new.example.test", "domain", "x", "x", "x", "New", "", "50"`,
		`"2026-10-18 00:00:00", "2", "edge.example.test", "domain", "x", "x", "x", "Edge", "", "50"`,
		`"2026-10-17 23:59:59", "3", "old.example.test", "domain", "x", "x", "x", "Old", "", "50"`,
	}, "\n")
	entries, err := parseThreatFox(strings.NewReader(csv))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Value)
	}
	if strings.Join(got, ",") != "new.example.test,edge.example.test" {
		t.Errorf("应只保留 14 天窗口内的条目，实际 %v", got)
	}
	if _, err := parseThreatFox(strings.NewReader(`"昨天", "1", "a.example.test", "domain", "x", "x", "x", "A"`)); err == nil {
		t.Error("时间格式错误必须拒绝")
	}
}

// 从没保存过开关时只开非可选源：可选源要管理员在控制台手动打开。
func TestDefaultSettingsSkipOptional(t *testing.T) {
	enabled := defaultSettings().Enabled
	for _, feed := range Catalog {
		on := false
		for _, id := range enabled {
			on = on || id == feed.ID
		}
		if on == feed.Optional {
			t.Errorf("源 %s：Optional=%v 时默认开启应为 %v", feed.ID, feed.Optional, !feed.Optional)
		}
	}
	var netapi *Feed
	for i := range Catalog {
		if Catalog[i].ID == "netapi" {
			netapi = &Catalog[i]
		}
	}
	if netapi == nil || !netapi.Optional || netapi.Attribution == "" {
		t.Fatalf("NetAPI 源必须是可选源并带署名说明页：%+v", netapi)
	}
}
