package vtlookup

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

const sha256Test = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func TestNormalizeHash(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{strings.Repeat("A", 32), strings.Repeat("a", 32)},
		{strings.Repeat("b", 40), strings.Repeat("b", 40)},
		{strings.ToUpper(sha256Test), sha256Test},
	} {
		got, err := NormalizeHash(c.in)
		if err != nil || got != c.want {
			t.Errorf("NormalizeHash(%q) = %q %v", c.in, got, err)
		}
	}
	for _, bad := range []string{"", "abc", strings.Repeat("g", 32), strings.Repeat("a", 33)} {
		if _, err := NormalizeHash(bad); err == nil || !strings.Contains(err.Error(), "MD5/SHA-1/SHA-256") {
			t.Errorf("应拒绝 %q: %v", bad, err)
		}
	}
}

func TestQueryContract(t *testing.T) {
	calls := 0
	client := &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "GET" || r.URL.String() != "https://vt.test/api/v3/files/"+sha256Test {
			t.Fatalf("错误接口: %s %s", r.Method, r.URL)
		}
		if r.Header.Get("x-apikey") != "test-secret" {
			t.Fatal("缺少 x-apikey")
		}
		body := `{"data":{"attributes":{"last_analysis_stats":{"malicious":2,"suspicious":1,"undetected":50,"harmless":5},"meaningful_name":"evil.exe","type_description":"Win32 EXE","size":1234,"tlsh":"T1` + strings.ToUpper(tlshVec) + `","first_submission_date":1700000000,"last_analysis_results":{"A":{"engine_name":"Zeta","result":"Trojan","category":"malicious"},"B":{"engine_name":"Alpha","result":"Susp","category":"suspicious"},"C":{"engine_name":"Clean","result":null,"category":"undetected"}}}},"error":null}`
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})}
	result, err := Query(context.Background(), client, "https://vt.test", "test-secret", sha256Test)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 || result.Provider != "virustotal" || !result.Found || result.Hash != sha256Test {
		t.Fatalf("基础字段错误: %+v", result)
	}
	if result.Stats.Malicious != 2 || result.Stats.Suspicious != 1 || result.Stats.Undetected != 50 || result.Stats.Harmless != 5 {
		t.Fatalf("统计错误: %+v", result.Stats)
	}
	if result.Name != "evil.exe" || result.Type != "Win32 EXE" || result.Size != 1234 || result.TLSH != tlshVec {
		t.Fatalf("文件元数据错误: %+v", result)
	}
	if len(result.Engines) != 2 || result.Engines[0].Engine != "Alpha" || result.Engines[0].Verdict != "suspicious" || result.Engines[0].Result != "Susp" || result.Engines[1].Engine != "Zeta" {
		t.Fatalf("引擎列表排序/过滤错误: %+v", result.Engines)
	}
	if result.QueriedAt.IsZero() || result.ExpiresAt.Sub(result.QueriedAt) != CacheTTL {
		t.Fatalf("时间字段错误: %+v", result)
	}
}

func TestQueryStatuses(t *testing.T) {
	client := func(status int, body string) *http.Client {
		return &http.Client{Transport: transport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{"Location": []string{"https://other.invalid"}}}, nil
		})}
	}
	if r, err := Query(context.Background(), client(404, `{}`), "", "k", sha256Test); err != nil || r.Found {
		t.Fatalf("404 应返回 Found=false: %v %+v", err, r)
	}
	if _, err := Query(context.Background(), client(429, ``), "", "k", sha256Test); !errors.Is(err, ErrQuota) {
		t.Fatalf("429 应 ErrQuota: %v", err)
	}
	for _, s := range []int{401, 403} {
		if _, err := Query(context.Background(), client(s, ``), "", "k", sha256Test); !errors.Is(err, ErrAuth) {
			t.Fatalf("%d 应 ErrAuth: %v", s, err)
		}
	}
	for _, s := range []int{302, 500} {
		if _, err := Query(context.Background(), client(s, `secret`), "", "k", sha256Test); err == nil {
			t.Fatalf("%d 不应成功", s)
		}
	}
	if _, err := Query(context.Background(), client(200, strings.Repeat("x", (256<<10)+1)), "", "k", sha256Test); err == nil {
		t.Fatal("超长响应应拒绝")
	}
	if _, err := Query(context.Background(), client(200, `not json`), "", "k", sha256Test); err == nil {
		t.Fatal("坏 JSON 应拒绝")
	}
	if _, err := Query(context.Background(), client(200, `{}`), "", "", sha256Test); !errors.Is(err, ErrDisabled) {
		t.Fatalf("空 key 应 ErrDisabled: %v", err)
	}
}

// 重定向不跟随：否则 Location 会带着 x-apikey 去别的域名
func TestNoRedirect(t *testing.T) {
	var seen []string
	client := &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
		seen = append(seen, r.URL.String())
		return &http.Response{StatusCode: 302, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{"Location": []string{"https://evil.invalid/leak"}}}, nil
	})}
	_, err := Query(context.Background(), client, "https://vt.test", "k", sha256Test)
	if err == nil || len(seen) != 1 || seen[0] != "https://vt.test/api/v3/files/"+sha256Test {
		t.Fatalf("重定向被跟随: %v %v", err, seen)
	}
}

func TestQuotaReservation(t *testing.T) {
	now := time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
	var q quota
	if q.reserve(now, 1, 2) != nil {
		t.Fatal("首条应通过")
	}
	if q.reserve(now, 1, 2) != ErrQuota {
		t.Fatal("分钟超限应拒绝")
	}
	if q.reserve(now.Add(time.Minute), 1, 2) != nil {
		t.Fatal("新分钟应允许")
	}
	if q.reserve(now.Add(2*time.Minute), 1, 2) != ErrQuota {
		t.Fatal("日额度超限应拒绝")
	}
	if q.reserve(now.Add(24*time.Hour), 1, 2) != nil {
		t.Fatal("新日期应恢复额度")
	}
	if q.reserve(now, 0, 2) != ErrQuota {
		t.Fatal("零额度应拒绝")
	}
}

func TestNormalizeTLSH(t *testing.T) {
	if got, err := normalizeTLSH("T1" + strings.ToUpper(tlshVec)); err != nil || got != tlshVec {
		t.Fatalf("T1 归一错误: %q %v", got, err)
	}
	if _, err := normalizeTLSH("abc"); err == nil {
		t.Fatal("短 TLSH 应拒绝")
	}
}

const tlshVec = "85612457711447441447344c33ccdc7fdfdcc73011110011107051034404110dcccdc0"
