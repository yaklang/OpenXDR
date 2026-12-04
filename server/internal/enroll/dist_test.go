package enroll

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func writeDistFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDistributionInventory(t *testing.T) {
	dir := t.TempDir()
	d := AgentDist(dir)
	writeDistFile(t, dir, "openxdr-agent-windows-amd64.exe", "windows")
	writeDistFile(t, dir, "openxdr-agent-linux-arm64", "linux")
	writeDistFile(t, dir, "openxdr-sensor-linux-amd64", "sensor")
	if err := os.Mkdir(filepath.Join(dir, "openxdr-agent-linux-amd64"), 0700); err != nil {
		t.Fatal(err)
	}
	if got := d.Available(); !slices.Equal(got, []string{"linux-arm64", "windows-amd64"}) {
		t.Fatalf("可下载的平台 %v", got)
	}
}

func TestDistributionHash(t *testing.T) {
	const platform = "linux-amd64"
	const name = "openxdr-agent-linux-amd64"
	for _, tc := range []struct {
		name, contents string
		delta          time.Duration
	}{
		{"changed_size_with_same_mtime", "replacement", 0},
		{"changed_mtime_with_same_size", "new", time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := AgentDist(t.TempDir())
			stamp := time.Unix(1700000000, 0)
			for _, revision := range []struct {
				body  string
				mtime time.Time
			}{{"old", stamp}, {tc.contents, stamp.Add(tc.delta)}} {
				path := writeDistFile(t, d.Dir, name, revision.body)
				if err := os.Chtimes(path, revision.mtime, revision.mtime); err != nil {
					t.Fatal(err)
				}
				want := fmt.Sprintf("%x", sha256.Sum256([]byte(revision.body)))
				if got := d.SHA256(platform); got != want {
					t.Fatalf("安装包 %q 的哈希 %s，期望 %s", revision.body, got, want)
				}
			}
		})
	}
	t.Run("removed_artifact_invalidates_cached_hash", func(t *testing.T) {
		d := AgentDist(t.TempDir())
		path := writeDistFile(t, d.Dir, name, "old")
		if d.SHA256(platform) == "" {
			t.Fatal("未读到安装包哈希")
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if got := d.SHA256(platform); got != "" {
			t.Fatalf("已删除的安装包仍有哈希 %s", got)
		}
	})
	t.Run("concurrent_platforms_keep_separate_hashes", func(t *testing.T) {
		d := AgentDist(t.TempDir())
		stamp := time.Unix(1700000000, 0)
		packages := map[string]string{"linux-amd64": "amd", "linux-arm64": "arm"}
		for platform, body := range packages {
			path := writeDistFile(t, d.Dir, "openxdr-agent-"+platform, body)
			if err := os.Chtimes(path, stamp, stamp); err != nil {
				t.Fatal(err)
			}
		}
		start := make(chan struct{})
		var wg sync.WaitGroup
		for range 8 {
			for platform, body := range packages {
				wg.Go(func() {
					<-start
					if got, want := d.SHA256(platform), fmt.Sprintf("%x", sha256.Sum256([]byte(body))); got != want {
						t.Errorf("%s 哈希 %s，期望 %s", platform, got, want)
					}
				})
			}
		}
		close(start)
		wg.Wait()
	})
}

func TestDistributionSignature(t *testing.T) {
	for _, tc := range []struct {
		name, sidecar string
		want          []byte
	}{
		{"accepts_hex_with_trailing_newline", strings.Repeat("AB", 64) + "\r\n", bytes.Repeat([]byte{0xab}, 64)},
		{"rejects_truncated_signature", strings.Repeat("AB", 63), nil},
		{"rejects_nonhex_signature", strings.Repeat("AB", 63) + "XX", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := SensorDist(t.TempDir())
			writeDistFile(t, d.Dir, "openxdr-sensor-linux-arm64.sig", tc.sidecar)
			if got := d.Signature("linux-arm64"); !bytes.Equal(got, tc.want) || (got == nil) != (tc.want == nil) {
				t.Fatalf("解析后的签名 %x，期望 %x", got, tc.want)
			}
		})
	}
}

func TestDistributionDownloads(t *testing.T) {
	t.Run("routes_select_product_binary", func(t *testing.T) {
		dir := t.TempDir()
		handler := (&Service{}).Public(NewDists(dir))
		for _, kind := range []string{"agent", "sensor", "tray"} {
			writeDistFile(t, dir, "openxdr-"+kind+"-windows-amd64.exe", kind)
		}
		for _, kind := range []string{"agent", "sensor", "tray"} {
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/enroll/"+kind+"/windows-amd64", nil))
			if w.Code != http.StatusOK || w.Body.String() != kind || w.Header().Get("Content-Type") != "application/octet-stream" {
				t.Errorf("%s 下载响应 %d %q %q", kind, w.Code, w.Body.String(), w.Header().Get("Content-Type"))
			}
		}
	})
	t.Run("partial_download_serves_requested_bytes", func(t *testing.T) {
		dir := t.TempDir()
		writeDistFile(t, dir, "openxdr-agent-linux-amd64", "0123456789")
		req := httptest.NewRequest(http.MethodGet, "/api/enroll/agent/linux-amd64", nil)
		req.Header.Set("Range", "bytes=3-6")
		w := httptest.NewRecorder()
		(&Service{}).Public(NewDists(dir)).ServeHTTP(w, req)
		if w.Code != http.StatusPartialContent || w.Body.String() != "3456" || w.Header().Get("Content-Range") != "bytes 3-6/10" {
			t.Fatalf("分段下载响应 %d %q %q", w.Code, w.Body.String(), w.Header().Get("Content-Range"))
		}
	})
}
