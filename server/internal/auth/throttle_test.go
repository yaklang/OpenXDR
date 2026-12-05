package auth

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestThrottleBackoff(t *testing.T) {
	th := &throttle{failures: map[string]*failEntry{}}
	now := time.Now()

	// 免费额度内不拦
	for i := 0; i < throttleAfter-1; i++ {
		th.Fail("1.2.3.4", now)
	}
	if th.Blocked("1.2.3.4", now) {
		t.Fatal("未超阈值不该被拦")
	}

	// 达到阈值进入退避
	th.Fail("1.2.3.4", now)
	if !th.Blocked("1.2.3.4", now) {
		t.Fatal("超阈值应被拦")
	}
	// 别的来源不受影响
	if th.Blocked("5.6.7.8", now) {
		t.Fatal("其他来源不该被拦")
	}
	// 退避期过了自动放行
	if th.Blocked("1.2.3.4", now.Add(throttleBase+time.Second)) {
		t.Fatal("退避期过后应放行")
	}

	// 继续失败退避翻倍
	th.Fail("1.2.3.4", now)
	if th.Blocked("1.2.3.4", now.Add(throttleBase+time.Second)) != true {
		t.Fatal("再次失败退避应翻倍到 60s")
	}

	// 成功清零
	th.Clear("1.2.3.4")
	if th.Blocked("1.2.3.4", now) {
		t.Fatal("清零后不该被拦")
	}
}

func TestThrottlePrune(t *testing.T) {
	th := &throttle{failures: map[string]*failEntry{}}
	now := time.Now()
	th.failures["expired"] = &failEntry{count: 10, until: now.Add(-time.Minute)}
	th.failures["active"] = &failEntry{count: 10, until: now.Add(time.Hour)}
	th.mu.Lock()
	th.prune(now)
	th.mu.Unlock()
	if _, ok := th.failures["expired"]; ok {
		t.Error("过期条目应被清掉")
	}
	if _, ok := th.failures["active"]; !ok {
		t.Error("活跃条目不该被清")
	}
}

// 检查与占位原子：同一来源并发的尝试，最多放过免费额度那么多，全失败后进入退避；
// 退避期过后同时只放一个
func TestThrottleConcurrentBegin(t *testing.T) {
	th := &throttle{failures: map[string]*failEntry{}}
	now := time.Now()
	var wg sync.WaitGroup
	var passed atomic.Int32
	for range 100 {
		wg.Go(func() {
			if th.Begin("1.2.3.4", now) {
				passed.Add(1)
			}
		})
	}
	wg.Wait()
	if n := passed.Load(); n != throttleAfter {
		t.Fatalf("并发尝试应只放过 %d 个，实际 %d", throttleAfter, n)
	}
	for range throttleAfter {
		th.Fail("1.2.3.4", now)
	}
	if th.Begin("1.2.3.4", now) {
		t.Fatal("全部失败后应进入退避")
	}
	later := now.Add(throttleBase + time.Second)
	if !th.Begin("1.2.3.4", later) || th.Begin("1.2.3.4", later) {
		t.Fatal("退避期过后同时只放一个")
	}
	th.Clear("1.2.3.4")
	if !th.Begin("1.2.3.4", later) {
		t.Fatal("成功清零后应放行")
	}
}

func TestThrottleRelease(t *testing.T) {
	th := &throttle{failures: map[string]*failEntry{}}
	now := time.Now()
	// 反复 Begin + Release（如服务端建会话失败）不得泄漏 inflight 导致永久 429
	for range throttleAfter * 3 {
		if !th.Begin("1.2.3.4", now) {
			t.Fatal("Release 后不应锁死该 IP")
		}
		th.Release("1.2.3.4")
	}
	if _, ok := th.failures["1.2.3.4"]; ok {
		t.Fatal("count 与 inflight 归零后应清理条目")
	}
}
