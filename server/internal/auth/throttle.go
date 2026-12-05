package auth

import (
	"net"
	"net/http"
	"sync"
	"time"
)

// 登录失败限速：同一来源反复失败后指数退避。
// 状态在内存里，重启即清零——爆破防护要的是把速率压下来，不是永久封禁。
const (
	// 免费失败次数，超过开始退避。手滑输错几次不该被锁
	throttleAfter = 5
	throttleBase  = 30 * time.Second
	// 退避封顶：30s << 7 ≈ 64 分钟
	throttleMaxShift = 7
	// map 兜底上限，防御伪造源地址撑爆内存
	throttleMaxKeys = 10000
)

type failEntry struct {
	count int
	until time.Time
	// 已放行、还没出结果的尝试：检查与占位在同一把锁里，并发请求不能一起穿过退避检查
	inflight int
}

type throttle struct {
	mu       sync.Mutex
	failures map[string]*failEntry
}

var loginThrottle = &throttle{failures: map[string]*failEntry{}}

// Blocked 当前是否处于退避期。
func (t *throttle) Blocked(key string, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.failures[key]
	return e != nil && now.Before(e.until)
}

// Begin 原子地检查并占位：退避期内、或进行中的尝试全失败就会超出免费次数时拒绝；
// 退避期过后同时只放一个。放行的尝试必须以 Fail、Clear 或 Release 收尾。
func (t *throttle) Begin(key string, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.entry(key, now)
	if now.Before(e.until) || (e.inflight > 0 && e.count+e.inflight >= throttleAfter) {
		return false
	}
	e.inflight++
	return true
}

// Release 释放占位但不记失败（用于密码已校验后因服务端错误提前返回的路径，避免 inflight 泄漏）。
func (t *throttle) Release(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.failures[key]
	if e == nil {
		return
	}
	if e.inflight > 0 {
		e.inflight--
	}
	if e.count == 0 && e.inflight == 0 {
		delete(t.failures, key)
	}
}

// Fail 记一次失败并释放占位。超过免费次数后，每多错一次退避时间翻倍。
func (t *throttle) Fail(key string, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.entry(key, now)
	if e.inflight > 0 {
		e.inflight--
	}
	e.count++
	if e.count >= throttleAfter {
		shift := min(e.count-throttleAfter, throttleMaxShift)
		e.until = now.Add(throttleBase << shift)
	}
}

// Clear 登录成功即清零，正常用户不背历史包袱。
func (t *throttle) Clear(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.failures, key)
}

// entry 取或建条目。调用方持锁。
func (t *throttle) entry(key string, now time.Time) *failEntry {
	if len(t.failures) >= throttleMaxKeys {
		t.prune(now)
	}
	e := t.failures[key]
	if e == nil {
		e = &failEntry{}
		t.failures[key] = e
	}
	return e
}

// prune 清掉退避期已过、没有进行中尝试的条目。调用方持锁。
func (t *throttle) prune(now time.Time) {
	for k, e := range t.failures {
		if now.After(e.until) && e.inflight == 0 {
			delete(t.failures, k)
		}
	}
}

func clientIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}
