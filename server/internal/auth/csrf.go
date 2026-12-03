package auth

import (
	"log/slog"
	"net/http"
	"os"
	"strings"
)

// protectOrigin 拒绝跨源的浏览器写请求，登录和登出也在内：SameSite 隔不开同站点的其它端口。
// 判定交给标准库：有 Sec-Fetch-Site 就看它，没有就比 Origin 与 Host 的主机部分；
// 两个头都没有的是非浏览器客户端，照常走既有认证。
// 明文 HTTP 的入口浏览器不发 Sec-Fetch-Site，前面的反代又改写了 Host 时，把控制台地址写进 TRUSTED_ORIGINS。
func protectOrigin(next http.Handler) http.Handler {
	p := http.NewCrossOriginProtection()
	for _, origin := range append(strings.Split(os.Getenv("TRUSTED_ORIGINS"), ","), os.Getenv("ENROLL_PUBLIC_URL")) {
		origin = strings.TrimRight(strings.TrimSpace(origin), "/")
		if origin == "" {
			continue
		}
		if err := p.AddTrustedOrigin(origin); err != nil {
			slog.Warn("忽略不合法的可信来源", "origin", origin, "err", err)
		}
	}
	p.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "请求来源不受信任", http.StatusForbidden)
	}))
	return p.Handler(next)
}
