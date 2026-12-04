package main

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"openxdr/server/internal/ipdb"
)

type releaseTransport func(*http.Request) (*http.Response, error)

func (f releaseTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDatabaseReleaseUpdate(t *testing.T) {
	fixtures := map[string][]byte{}
	for _, name := range []string{ipdb.ASNFile, ipdb.CountryFile} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "internal", "ipdb", "testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		zip := gzip.NewWriter(&buf)
		if _, err := zip.Write(raw); err != nil {
			t.Fatal(err)
		}
		if err := zip.Close(); err != nil {
			t.Fatal(err)
		}
		fixtures[name] = buf.Bytes()
	}
	asn := func(month string) string { return "dbip-asn-lite-" + month + ".mmdb.gz" }
	country := func(month string) string { return "dbip-country-lite-" + month + ".mmdb.gz" }
	jan := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name, month string
		now         time.Time
		want        []string
		status      map[string]int
		truncated   bool
		installed   string
	}{
		{"missing_second_file_retries_both_across_year", "", jan, []string{asn("2027-01"), country("2027-01"), asn("2026-12"), country("2026-12")}, map[string]int{country("2027-01"): 404}, false, "2026-12"},
		{"month_uses_utc_boundary", "", time.Date(2027, 1, 1, 1, 0, 0, 0, time.FixedZone("UTC+8", 8*3600)), []string{asn("2026-12"), country("2026-12")}, nil, false, "2026-12"},
		{"explicit_month_never_falls_back", "2026-10", jan, []string{asn("2026-10")}, map[string]int{asn("2026-10"): 404}, false, ""},
		{"provider_outage_preserves_installed_pair", "", jan, []string{asn("2027-01"), country("2027-01")}, map[string]int{country("2027-01"): 503}, false, ""},
		{"truncated_archive_cleans_staging", "", jan, []string{asn("2027-01"), country("2027-01")}, nil, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, name := range []string{ipdb.ASNFile, ipdb.CountryFile, "NOTICE"} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte("previous "+name), 0600); err != nil {
					t.Fatal(err)
				}
			}
			var requests []string
			client := &http.Client{Transport: releaseTransport(func(r *http.Request) (*http.Response, error) {
				name := filepath.Base(r.URL.Path)
				requests = append(requests, name)
				code := tc.status[name]
				if code == 0 {
					code = http.StatusOK
				}
				payload := fixtures[ipdb.ASNFile]
				if strings.HasPrefix(name, "dbip-country-") {
					payload = fixtures[ipdb.CountryFile]
					if tc.truncated {
						payload = payload[:len(payload)-4]
					}
				}
				return &http.Response{StatusCode: code, Body: io.NopCloser(bytes.NewReader(payload))}, nil
			})}
			err := update(client, dir, tc.month, tc.now)
			if (err == nil) != (tc.installed != "") || !slices.Equal(requests, tc.want) {
				t.Fatalf("请求 %v，期望 %v，错误 %v", requests, tc.want, err)
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 3 {
				t.Fatal(entries, err)
			}
			for _, file := range entries {
				name := file.Name()
				got, err := os.ReadFile(filepath.Join(dir, name))
				if err != nil {
					t.Fatal(err)
				}
				switch {
				case tc.installed == "":
					if string(got) != "previous "+name {
						t.Fatalf("失败后文件被替换: %s", name)
					}
				case name == "NOTICE":
					if !strings.Contains(string(got), "DB-IP Lite "+tc.installed) {
						t.Fatalf("版本声明有误: %s", got)
					}
				default:
					want, err := os.ReadFile(filepath.Join("..", "..", "internal", "ipdb", "testdata", name))
					if err != nil || !bytes.Equal(got, want) {
						t.Fatalf("安装文件不符: %s %v", name, err)
					}
				}
			}
		})
	}
}
