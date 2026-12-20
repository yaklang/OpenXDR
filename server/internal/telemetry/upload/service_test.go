package upload

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"openxdr/server/internal/aiconf"
	"openxdr/server/internal/containment"
	"openxdr/server/internal/notify"
	"openxdr/server/internal/telemetry/payload"
)

// stubStore 用内存实现 Store 的最小行为，避免单元测试依赖 Postgres。
// Service 只通过 store.Load/Salt/openSalt/effectiveEndpoint/recordUpload/attachDB 交互。
func newTestService(t *testing.T, endpoint string, enabled bool, tiers []string) (*Service, *Store) {
	t.Helper()
	st := Settings{
		Enabled:        enabled,
		Tiers:          tiers,
		Endpoint:       endpoint,
		InstallID:      "11111111-2222-4333-8444-555555555555",
		SaltVersion:    1,
		SaltSealed:     []byte("sealed"),
		ConsentVersion: 1,
		GrantedAt:      "2026-12-01T08:00:00Z",
		GrantedBy:      "admin",
	}
	store := &Store{}
	store.testSettings = &st
	store.testSalt = []byte("0123456789abcdef0123456789abcdef")
	svc := NewService(store, nil, testSources())
	return svc, store
}

func testSources() Sources {
	return Sources{
		Version: "v0.7.0", Build: "release", Commit: "abc1234", GoVersion: "go1.27", OS: "linux", Arch: "amd64",
		Deployment: payload.Deployment{Mode: "standalone", QueueShards: 32},
		AIConfig: func() aiconf.Config {
			return aiconf.Config{Model: "m-triage", PiModel: "m-pi", Protocol: "chat-completions"}
		},
		NotifyTarget: func(context.Context) notify.Target {
			return notify.Target{URL: "https://hook.example/x", Format: "dingtalk"}
		},
		ResponseEnabled:    true,
		ContainmentEnabled: true,
		ContainmentScope:   "production",
		RetentionDays:      func() int { return 30 },
		Selfwatch:          true,
		ContainmentStatus: func(context.Context) (containment.Status, error) {
			return containment.Status{Enabled: true, Scope: "production"}, nil
		},
		DecoyEnabled: func(context.Context) bool { return false },
		Ingest: func() IngestCounters {
			return IngestCounters{Processed: 150, Duplicates: 12, FailedDecode: 3, FailedPoison: 1, FailedProcess: 2, DroppedEvents: 5}
		},
	}
}

func TestUploadGzipHeadersAndRecord(t *testing.T) {
	var got struct {
		method, path, encoding, contentType, install, schema string
		body                                                 []byte
	}
	recv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.method = r.Method
		got.path = r.URL.Path
		got.encoding = r.Header.Get("Content-Encoding")
		got.contentType = r.Header.Get("Content-Type")
		got.install = r.Header.Get("X-OpenXDR-Install")
		got.schema = r.Header.Get("X-OpenXDR-Schema")
		raw, _ := io.ReadAll(r.Body)
		got.body = raw
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"accepted":true}`))
	}))
	t.Cleanup(recv.Close)

	svc, _ := newTestService(t, recv.URL, true, []string{payload.TierProfile})
	p := &payload.Payload{
		SchemaVersion: payload.SchemaVersion,
		BatchID:       "6d1e4a2c-1b2c-4d5e-8f90-123456789abc",
		InstallID:     "11111111-2222-4333-8444-555555555555",
		SentAt:        time.Date(2026, 12, 17, 0, 5, 0, 0, time.UTC),
		Window:        payload.Window{From: "2026-12-16", To: "2026-12-16"},
		Server: payload.Server{
			Version: "v0.7.0", Build: "release", GoVersion: "go1.27", OS: "linux", Arch: "amd64",
			Deployment: payload.Deployment{Mode: "standalone", QueueShards: 32},
		},
		Consent:   payload.Consent{Version: 1, Tiers: []string{payload.TierProfile}, GrantedAt: "2026-12-01T08:00:00Z", GrantedByRole: "admin"},
		Pseudonym: payload.Pseudonym{SaltVersion: 1},
		Tiers:     payload.TiersPayload{Profile: &payload.ProfileTier{}},
	}
	rec, err := svc.Upload(context.Background(), p)
	if err != nil {
		t.Fatalf("Upload 返回错误: %v", err)
	}
	if rec.Status != "sent" || rec.HTTPStatus != http.StatusAccepted || rec.Error != "" {
		t.Fatalf("上传记录不对: %+v", rec)
	}
	if got.method != http.MethodPost || got.path != "/" || got.encoding != "gzip" ||
		got.contentType != "application/json" || got.install != p.InstallID || got.schema != "1" {
		t.Fatalf("请求头/方法不对: %+v", got)
	}
	// 解压后应为合法载荷 JSON，且 stats.bytes 已回填为未压缩字节数
	zr, err := gzip.NewReader(strings.NewReader(string(got.body)))
	if err != nil {
		t.Fatalf("请求体不是合法 gzip: %v", err)
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(raw)) != rec.Bytes || rec.Bytes == 0 {
		t.Fatalf("bytes 应为未压缩 JSON 字节数: rec=%d len=%d", rec.Bytes, len(raw))
	}
	var decoded payload.Payload
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("解压后不是合法载荷 JSON: %v", err)
	}
	if decoded.Stats.Bytes != int(rec.Bytes) {
		t.Fatalf("payload.stats.bytes=%d 应与未压缩字节数 %d 一致", decoded.Stats.Bytes, rec.Bytes)
	}
	if errs := payload.Validate(&decoded, nil); len(errs) > 0 {
		t.Fatalf("发送的载荷校验失败: %v", errs)
	}
}

func TestUploadFailureRecorded(t *testing.T) {
	recv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("boom " + strings.Repeat("x", 1000)))
	}))
	t.Cleanup(recv.Close)
	svc, _ := newTestService(t, recv.URL, true, []string{payload.TierProfile})
	p := sampleValidPayload()
	rec, err := svc.Upload(context.Background(), p)
	if err != nil {
		t.Fatalf("上传失败也应以记录返回而非 error: %v", err)
	}
	if rec.Status != "failed" || rec.HTTPStatus != 500 || rec.Error == "" {
		t.Fatalf("失败记录不对: %+v", rec)
	}
	if len(rec.Error) > 500 {
		t.Fatalf("error 应截断到 500 字节: %d", len(rec.Error))
	}
	// 网络错误（不可达端口）
	svc2, _ := newTestService(t, "http://127.0.0.1:1/v1/batches", true, []string{payload.TierProfile})
	rec2, err := svc2.Upload(context.Background(), sampleValidPayload())
	if err != nil {
		t.Fatalf("网络错误也应以记录返回: %v", err)
	}
	if rec2.Status != "failed" || rec2.HTTPStatus != 0 || rec2.Error == "" {
		t.Fatalf("网络错误记录不对: %+v", rec2)
	}
}

func TestUploadNowDisabled(t *testing.T) {
	svc, _ := newTestService(t, "http://127.0.0.1:1/v1/batches", false, nil)
	if _, err := svc.UploadNow(context.Background()); err != ErrDisabled {
		t.Fatalf("未开启 UploadNow 应返回 ErrDisabled，得到 %v", err)
	}
}

func TestForgetRemote(t *testing.T) {
	var gotMethod, gotPath string
	recv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath = r.Method, r.URL.Path
		_, _ = w.Write([]byte(`{"deleted":3}`))
	}))
	t.Cleanup(recv.Close)
	svc, _ := newTestService(t, recv.URL+"/v1/batches", true, []string{payload.TierProfile})
	install := "11111111-2222-4333-8444-555555555555"
	if err := svc.ForgetRemote(context.Background(), recv.URL+"/v1/batches", install); err != nil {
		t.Fatalf("ForgetRemote 失败: %v", err)
	}
	if gotMethod != http.MethodDelete || gotPath != "/install/"+install {
		t.Fatalf("ForgetRemote 请求不对: %s %s", gotMethod, gotPath)
	}
	// endpoint 已是基地址时同样拼 /install/
	gotPath = ""
	if err := svc.ForgetRemote(context.Background(), recv.URL, install); err != nil {
		t.Fatalf("ForgetRemote 基地址失败: %v", err)
	}
	if gotPath != "/install/"+install {
		t.Fatalf("基地址应拼 /install/<id>: %s", gotPath)
	}
}

func TestPreviewValidatesWithoutDB(t *testing.T) {
	// 只勾 profile（不查库的部分仍需库查询，这里用 nil db 验证错误传播）
	svc, _ := newTestService(t, "http://127.0.0.1:1/v1/batches", true, []string{payload.TierProfile})
	if _, err := svc.Preview(context.Background(), []string{payload.TierProfile}); err == nil {
		t.Fatal("无数据库时预览 profile 应报错（整批失败，不产出空层）")
	}
	if _, err := svc.Preview(context.Background(), []string{"bogus"}); err == nil {
		t.Fatal("未知层预览应报错")
	}
	if _, err := svc.Preview(context.Background(), nil); err == nil {
		t.Fatal("空层预览应报错")
	}
}

func sampleValidPayload() *payload.Payload {
	return &payload.Payload{
		SchemaVersion: payload.SchemaVersion,
		BatchID:       "6d1e4a2c-1b2c-4d5e-8f90-123456789abc",
		InstallID:     "11111111-2222-4333-8444-555555555555",
		SentAt:        time.Date(2026, 12, 17, 0, 5, 0, 0, time.UTC),
		Window:        payload.Window{From: "2026-12-16", To: "2026-12-16"},
		Server: payload.Server{
			Version: "v0.7.0", Build: "release", GoVersion: "go1.27", OS: "linux", Arch: "amd64",
			Deployment: payload.Deployment{Mode: "standalone", QueueShards: 32},
		},
		Consent:   payload.Consent{Version: 1, Tiers: []string{payload.TierProfile}, GrantedAt: "2026-12-01T08:00:00Z", GrantedByRole: "admin"},
		Pseudonym: payload.Pseudonym{SaltVersion: 1},
		Tiers:     payload.TiersPayload{Profile: &payload.ProfileTier{}},
	}
}
