package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestBrowserOriginBoundary(t *testing.T) {
	t.Setenv("ENROLL_PUBLIC_URL", "https://xdr.example.com/")
	t.Setenv("TRUSTED_ORIGINS", "https://192.0.2.26, https://admin.internal.example, 不是地址")
	cases := []struct {
		name, method, host, origin, fetch string
		want                              int
	}{
		{"同源", "POST", "server:8080", "https://xdr.example.com", "same-origin", 204},
		{"地址栏直接发起", "POST", "server:8080", "", "none", 204},
		{"配置的公网地址", "POST", "server:8080", "https://xdr.example.com", "same-site", 204},
		{"配置的内网入口", "POST", "server:8080", "https://192.0.2.26", "same-site", 204},
		{"配置的内网域名", "POST", "server:8080", "https://admin.internal.example", "cross-site", 204},
		{"未配置的内网入口", "POST", "server:8080", "https://192.0.2.27", "same-site", 403},
		{"内网入口不允许降级 HTTP", "POST", "server:8080", "http://192.0.2.26", "same-site", 403},
		{"同站不同端口", "POST", "localhost:5173", "http://localhost:19443", "same-site", 403},
		{"跨站", "POST", "server:8080", "https://evil.example", "cross-site", 403},
		{"不透明来源", "POST", "server:8080", "null", "cross-site", 403},
		// 明文 HTTP 按 IP 访问：浏览器不发 Sec-Fetch-Site，退回比 Origin 与 Host
		{"明文同源", "POST", "10.0.0.5:5173", "http://10.0.0.5:5173", "", 204},
		{"明文不同端口", "POST", "10.0.0.5:5173", "http://10.0.0.5:8000", "", 403},
		{"明文跨站", "POST", "10.0.0.5:5173", "http://evil.example", "", 403},
		{"非浏览器 API 客户端", "POST", "server:8080", "", "", 204},
		{"跨站读请求不拦", "GET", "server:8080", "https://evil.example", "cross-site", 204},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := protectOrigin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
			for _, path := range []string{"/api/login", "/api/logout", "/api/users"} {
				r := httptest.NewRequest(c.method, "http://"+c.host+path, nil)
				if c.origin != "" {
					r.Header.Set("Origin", c.origin)
				}
				if c.fetch != "" {
					r.Header.Set("Sec-Fetch-Site", c.fetch)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != c.want {
					t.Errorf("%s: got %d want %d", path, w.Code, c.want)
				}
			}
		})
	}
	// 保护层必须位于登录处理之前，否则 nil DB 会暴露漏拦截。
	r := httptest.NewRequest("POST", "http://server/api/login", nil)
	r.Header.Set("Origin", "https://evil.example")
	w := httptest.NewRecorder()
	Middleware(nil, http.NotFoundHandler()).ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
}
