package intel

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"hash/crc32"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"openxdr/server/internal/hostimport"
)

func feedZIP(t testing.TB, names ...string) []byte {
	t.Helper()
	csv, err := os.ReadFile("testdata/threatfox.csv")
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, name := range names {
		w, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.Write(csv); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestThreatFoxZIP(t *testing.T) {
	valid := feedZIP(t, "full.csv")
	for _, tc := range []struct {
		name string
		data []byte
		ok   bool
	}{
		{"CSV压缩包", valid, true},
		{"多个文件", feedZIP(t, "one.csv", "two.csv"), false},
		{"错误类型", feedZIP(t, "index.html"), false},
		{"截断", valid[:len(valid)/2], false},
		{"空压缩包", feedZIP(t), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseThreatFoxZIP(bytes.NewReader(tc.data))
			if tc.ok && (err != nil || len(got) != 6) {
				t.Fatalf("有效 CSV 压缩包未完整解析: count=%d err=%v", len(got), err)
			}
			if !tc.ok && (err == nil || len(got) != 0) {
				t.Fatalf("损坏包不能返回部分情报: count=%d err=%v", len(got), err)
			}
		})
	}
}

func testVault(t testing.TB) *hostimport.Vault {
	t.Helper()
	v, err := hostimport.NewVault(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func sealedFeed(t testing.TB, v *hostimport.Vault, address, headerName, headerValue string) *customFeed {
	t.Helper()
	c := &customFeed{ID: "custom-test", Name: "测试", Format: "list", Severity: 3, Host: "example", HeaderName: headerName}
	var err error
	if c.URL, err = v.Seal(hostimport.Secret{Password: address}, "intel-feed:custom-test:url"); err != nil {
		t.Fatal(err)
	}
	if headerName != "" {
		if c.Header, err = v.Seal(hostimport.Secret{Password: headerValue}, "intel-feed:custom-test:header"); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

// 自定义源：解密出的地址与认证头原样发出，走出站放行清单给的 Transport，错误不回显地址
func TestCustomFeedRequest(t *testing.T) {
	var gotPath, gotHeader string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotHeader = r.URL.RequestURI(), r.Header.Get("Auth-Key")
		_, _ = w.Write([]byte("8.8.8.8:443\nevil.example.com\n"))
	}))
	defer srv.Close()
	v := testVault(t)
	address := srv.URL + "/v2/files/exports/secret-key-1234/list.txt?token=q"
	feed := sealedFeed(t, v, address, "Auth-Key", "header-secret").feed()
	f := &Feeds{Vault: v, Outbound: func(context.Context) (*http.Transport, error) {
		return srv.Client().Transport.(*http.Transport).Clone(), nil
	}}
	entries, err := f.fetch(context.Background(), feed)
	if err != nil || len(entries) != 2 {
		t.Fatalf("自定义源下载失败: %v %v", entries, err)
	}
	if gotPath != "/v2/files/exports/secret-key-1234/list.txt?token=q" || gotHeader != "header-secret" {
		t.Fatalf("地址或认证头不对: %q %q", gotPath, gotHeader)
	}
	if feed.URL != "https://example" {
		t.Fatalf("展示地址只能是主机名: %q", feed.URL)
	}
	f.Outbound = func(context.Context) (*http.Transport, error) {
		return &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("dial " + address)
		}}, nil
	}
	if _, err := f.fetch(context.Background(), feed); err == nil || strings.Contains(err.Error(), "secret-key") {
		t.Fatalf("错误必须隐藏地址: %v", err)
	}
	f.Vault = nil
	if _, err := f.fetch(context.Background(), feed); err == nil {
		t.Fatal("没有加密钥匙时不能下载")
	}
}

func TestCustomFeedDoesNotFollowRedirect(t *testing.T) {
	var secondCalls int
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { secondCalls++ }))
	defer target.Close()
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusFound)
	}))
	defer source.Close()
	v := testVault(t)
	f := &Feeds{Vault: v, Outbound: func(context.Context) (*http.Transport, error) {
		return source.Client().Transport.(*http.Transport).Clone(), nil
	}}
	if _, err := f.fetch(context.Background(), sealedFeed(t, v, source.URL+"/key/list", "X-Key", "k").feed()); err == nil || secondCalls != 0 {
		t.Fatal("带密钥的重定向必须拒绝")
	}
}

func TestCustomFeedInputValidate(t *testing.T) {
	ok := CustomFeedInput{Name: "ThreatFox", URL: "https://threatfox-api.abuse.ch/v2/files/exports/KEY/full.csv.zip", Format: "threatfox", Severity: 4}
	if host, err := ok.validate(); err != nil || host != "threatfox-api.abuse.ch" {
		t.Fatalf("合法输入被拒: %q %v", host, err)
	}
	for name, mut := range map[string]func(*CustomFeedInput){
		"空名称":        func(in *CustomFeedInput) { in.Name = " " },
		"未知格式":       func(in *CustomFeedInput) { in.Format = "csv" },
		"级别越界":       func(in *CustomFeedInput) { in.Severity = 6 },
		"明文 HTTP":    func(in *CustomFeedInput) { in.URL = "http://example.com/list" },
		"地址带口令":      func(in *CustomFeedInput) { in.URL = "https://u:p@example.com/list" },
		"只填认证头值":     func(in *CustomFeedInput) { in.HeaderValue = "x" },
		"认证头名非法":     func(in *CustomFeedInput) { in.HeaderName, in.HeaderValue = "Bad Header", "x" },
		"认证头覆盖 Host": func(in *CustomFeedInput) { in.HeaderName, in.HeaderValue = "host", "x" },
		"认证头值换行":     func(in *CustomFeedInput) { in.HeaderName, in.HeaderValue = "Auth-Key", "a\r\nb" },
	} {
		in := ok
		mut(&in)
		if _, err := in.validate(); err == nil {
			t.Errorf("%s 应被拒绝", name)
		}
	}
}

func TestThreatFoxZIPRejectsOversizedExpansion(t *testing.T) {
	var body bytes.Buffer
	writer := zip.NewWriter(&body)
	if _, err := writer.CreateRaw(&zip.FileHeader{Name: "full.csv", Method: zip.Store, UncompressedSize64: maxFeedBytes + 1}); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if entries, err := parseThreatFoxZIP(bytes.NewReader(body.Bytes())); err == nil || len(entries) != 0 {
		t.Fatal("超限的解压大小必须在展开前拒绝")
	}
}

// ZIP 目录完整且 CSV 内容合法，也必须消费到 EOF 才能发现 CRC 损坏。
func TestThreatFoxZIPChecksum(t *testing.T) {
	csv, err := os.ReadFile("testdata/threatfox.csv")
	if err != nil {
		t.Fatal(err)
	}
	for _, corrupt := range []bool{false, true} {
		checksum := crc32.ChecksumIEEE(csv)
		if corrupt {
			checksum ^= 1
		}
		var body bytes.Buffer
		writer := zip.NewWriter(&body)
		file, err := writer.CreateRaw(&zip.FileHeader{
			Name: "full.csv", Method: zip.Store, CRC32: checksum,
			CompressedSize64: uint64(len(csv)), UncompressedSize64: uint64(len(csv)),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write(csv); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		entries, err := parseThreatFoxZIP(bytes.NewReader(body.Bytes()))
		if corrupt && (err == nil || len(entries) != 0) {
			t.Fatal("CRC 损坏时不能接受已解析的 CSV 条目")
		}
		if !corrupt && (err != nil || len(entries) != 6) {
			t.Fatalf("相同内容在 CRC 正确时应被完整接受: count=%d err=%v", len(entries), err)
		}
	}
}
