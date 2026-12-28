package main

import (
	"database/sql"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"openxdr/server/internal/aiconf"
	"openxdr/server/internal/assetmap"
	"openxdr/server/internal/decoy"
	"openxdr/server/internal/enroll"
	"openxdr/server/internal/eventbus"
	"openxdr/server/internal/triage"
)

func testPublicMux(t *testing.T, db *sql.DB, bus eventbus.Bus) http.Handler {
	t.Helper()
	app := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "需要控制台会话", http.StatusUnauthorized)
	})
	reg := prometheus.NewRegistry()
	gauge := prometheus.NewGauge(prometheus.GaugeOpts{Name: "fixture_ready", Help: "测试指标"})
	reg.MustRegister(gauge)
	gauge.Set(2)
	return publicMux(app, db, nil, reg, &enroll.Service{}, enroll.NewDists(t.TempDir()), bus, nil, &decoy.Store{EnvOn: "false"}, nil, nil, nil)
}

func TestPublicHTTPRouting(t *testing.T) {
	t.Setenv("HOST_CREDENTIAL_KEY", "")
	h := testPublicMux(t, nil, nil)
	for _, tc := range []struct {
		name, method, path, body string
		status                   int
		want                     string
	}{
		{"进程健康", "GET", "/healthz", "", 200, "ok\n"},
		{"注册表指标", "GET", "/metrics", "", 200, "fixture_ready 2"},
		{"集成缺少主密钥", "GET", "/api/integration/v1/assets", "", 503, "HOST_CREDENTIAL_KEY"},
		{"禁用诱饵接入", "POST", "/api/decoy-runtime/checkin", "{}", 403, "诱饵功能未启用"},
		{"禁用诱饵运行时", "POST", "/api/deception-runtime/checkin", "{}", 403, "诱饵功能未启用"},
		{"接入参数损坏", "POST", "/api/enroll/register", "{", 400, "不是合法 JSON"},
		{"接入功能未配置", "POST", "/api/enroll/register", "{}", 503, "ENROLL_GRPC_URL"},
		{"未知平台包", "GET", "/api/enroll/agent/missing", "", 404, "未提供该平台"},
		{"未知接入接口", "GET", "/api/enroll/unknown", "", 404, "404"},
		{"控制台资产接口", "GET", "/api/assets", "", 401, "需要控制台会话"},
		{"接入令牌走控制台", "GET", "/api/enroll-tokens", "", 401, "需要控制台会话"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body)))
			if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.want) {
				t.Fatalf("HTTP %d：%s", w.Code, w.Body)
			}
		})
	}
	t.Run("主密钥启用集成鉴权", func(t *testing.T) {
		t.Setenv("HOST_CREDENTIAL_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
		w := httptest.NewRecorder()
		testPublicMux(t, nil, nil).ServeHTTP(w, httptest.NewRequest("GET", "/api/integration/v1/assets", nil))
		if w.Code != 401 || !strings.Contains(w.Body.String(), `"unauthorized"`) || w.Header().Get("X-Request-ID") == "" {
			t.Fatalf("集成鉴权响应 %d %s", w.Code, w.Body)
		}
	})
}

func TestPublishedInstallScripts(t *testing.T) {
	t.Setenv("HOST_CREDENTIAL_KEY", "")
	h := testPublicMux(t, nil, nil)
	for _, file := range []string{"install.sh", "install.ps1", "sensor-install.sh", "sensor-install.ps1", "uninstall.sh", "uninstall.ps1"} {
		t.Run(file, func(t *testing.T) {
			want, err := os.ReadFile("internal/enroll/" + file)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("GET", "/api/enroll/"+file, nil))
			mime := "text/plain; charset=utf-8"
			if strings.HasSuffix(file, ".sh") {
				mime = "text/x-shellscript; charset=utf-8"
			}
			if w.Code != 200 || w.Header().Get("Content-Type") != mime || w.Body.String() != string(want) {
				t.Fatalf("发布脚本与 %s 不符：HTTP %d, %s", file, w.Code, w.Header().Get("Content-Type"))
			}
			switch file {
			case "install.sh":
				if enroll.InstallScript("linux") != w.Body.String() {
					t.Error("远程纳管使用的 Linux 脚本与公开脚本不同")
				}
			case "install.ps1":
				if enroll.InstallScript("windows") != w.Body.String() {
					t.Error("远程纳管使用的 Windows 脚本与公开脚本不同")
				}
			}
		})
	}
}

func TestConsoleRouteRegistration(t *testing.T) {
	t.Setenv("VULN_SYNC_HOURS", "0")
	mux := http.NewServeMux()
	registerSQLRoutes(mux, nil)
	registerHostRoutes(t.Context(), mux, nil, nil, nil, nil, &enroll.Service{}, func() aiconf.Config { return aiconf.Config{} }, nil)
	registerSettingsRoutes(mux, nil, nil, nil, nil, nil, nil, nil, &enroll.Service{}, enroll.Dists{}, &decoy.Store{})
	llm := &triage.LLM{}
	registerAIRoutes(t.Context(), mux, nil, nil, func(feature string) *triage.LLM {
		if feature != "explain" {
			t.Fatalf("错误的模型用途 %q", feature)
		}
		return llm
	}, &assetmap.Engine{LLM: llm}, nil, nil)
	if !llm.NoThinking || llm.MaxTokens != triage.ShortReplyTokens {
		t.Error("未应用日志解释的模型限制")
	}
	for _, tc := range []struct{ path, pattern, allowed string }{
		{"/api/identity-directories/key/accounts", "/api/identity-directories/", "GET"},
		{"/api/temporal-gaps", "/api/temporal-gaps", "GET"},
		{"/api/settings/ai/accuracy", "/api/settings/ai/accuracy", "GET"},
		{"/api/setup/agreement", "/api/setup/", "POST"},
		{"/api/assets/key/vulns", "/api/assets/{id}/vulns", "GET"},
		{"/api/intel/feeds", "/api/intel/feeds", "GET"},
		{"/api/enroll-tokens", "/api/enroll-tokens", "POST"},
		{"/api/events/key/explain", "POST /api/events/{id}/explain", "POST"},
		{"/api/assets/key/profile", "/api/assets/{id}/profile", "GET"},
		{"/api/contacts", "/api/contacts", "GET"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			r := httptest.NewRequest("OPTIONS", tc.path, nil)
			_, pattern := mux.Handler(httptest.NewRequest(tc.allowed, tc.path, nil))
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, r)
			if pattern != tc.pattern || w.Code != 405 || !strings.Contains(w.Header().Get("Allow"), tc.allowed) {
				t.Fatalf("注册模式 %q，HTTP %d，允许 %q", pattern, w.Code, w.Header().Get("Allow"))
			}
		})
	}
}
