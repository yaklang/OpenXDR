package runparam

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestNormalize(t *testing.T) {
	for _, c := range []struct{ key, in, want string }{
		{"RETENTION_DAYS", " 45 ", "45"},
		{"RETENTION_DAYS", "0", "0"},
		{"CONNECTOR_EVENTS_PER_MINUTE", "512", "512"},
		{"BEACON_ENABLED", "1", "true"},
		{"BEACON_ENABLED", "FALSE", "false"},
		{"MAINTENANCE_WINDOW", "02:00-05:00", "02:00-05:00"},
		{"MAINTENANCE_WINDOW", "", ""},
		{"MAINTENANCE_TZ", "UTC", "UTC"},
	} {
		p, _ := Lookup(c.key)
		if got, err := p.normalize(c.in); err != nil || got != c.want {
			t.Errorf("%s=%q → %q %v，期望 %q", c.key, c.in, got, err, c.want)
		}
	}
	for _, c := range []struct{ key, in string }{
		{"RETENTION_DAYS", "-1"},
		{"RETENTION_DAYS", "30d"},
		{"FP_SUPPRESS_DAYS", "91"},
		{"BEACON_ENABLED", "yes"},
		{"MAINTENANCE_WINDOW", "2am"},
		{"MAINTENANCE_TZ", "Mars/Olympus"},
		{"CONNECTOR_INGEST_ENABLED", "maybe"},
		{"CONNECTOR_EVENTS_PER_MINUTE", "0"},
		{"CONNECTOR_EVENTS_PER_MINUTE", "511"},
	} {
		p, _ := Lookup(c.key)
		if _, err := p.normalize(c.in); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s=%q 应拒绝，得到 %v", c.key, c.in, err)
		}
	}
}

// 环境变量非空即锁定且优先；写错了 New 报错（启动失败），空值不算锁定
func TestEnvLocks(t *testing.T) {
	t.Setenv("RETENTION_DAYS", "45")
	t.Setenv("AGENT_AUTO_UPGRADE", "0")
	t.Setenv("MAINTENANCE_WINDOW", "")
	s, err := New(nil)
	if err != nil {
		t.Fatal(err)
	}
	s.apply(map[string]string{"RETENTION_DAYS": "7", "MAINTENANCE_WINDOW": "01:00-03:00"})
	if s.Int("RETENTION_DAYS") != 45 || s.Bool("AGENT_AUTO_UPGRADE") || s.Get("MAINTENANCE_WINDOW") != "01:00-03:00" {
		t.Fatalf("生效值不对：%v %v %q", s.Int("RETENTION_DAYS"), s.Bool("AGENT_AUTO_UPGRADE"), s.Get("MAINTENANCE_WINDOW"))
	}
	src := map[string]Source{}
	for _, e := range s.List() {
		src[e.Key] = e.Source
	}
	if src["RETENTION_DAYS"] != FromEnv || src["MAINTENANCE_WINDOW"] != FromConsole || src["UEBA_LEARNING_DAYS"] != FromDefault {
		t.Fatalf("来源不对：%v", src)
	}
	if _, err := s.Save(context.Background(), []Change{{Key: "RETENTION_DAYS", Value: "10"}}); !errors.Is(err, ErrLocked) {
		t.Fatalf("锁定项应拒绝修改，得到 %v", err)
	}

	t.Setenv("FP_SUPPRESS_MIN_RATIO", "150")
	if _, err := New(nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("环境变量越界应拒绝启动，得到 %v", err)
	}
}

// 关心的参数变了才重建；build 返回 nil 时空等；外层取消就退出
func TestReloading(t *testing.T) {
	s, err := New(nil)
	if err != nil {
		t.Fatal(err)
	}
	var builds, runs atomic.Int32
	task := s.Reloading([]string{"SUPPRESSION_RETRO_CLOSE_MINUTES"}, func() func(context.Context) {
		builds.Add(1)
		if s.Int("SUPPRESSION_RETRO_CLOSE_MINUTES") == 0 {
			return nil
		}
		return func(ctx context.Context) { runs.Add(1); <-ctx.Done() }
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { task(ctx); close(done) }()

	waitFor(t, func() bool { return runs.Load() == 1 })
	s.apply(map[string]string{"UEBA_LEARNING_DAYS": "3"}) // 无关参数
	time.Sleep(50 * time.Millisecond)
	if builds.Load() != 1 {
		t.Fatalf("无关参数变化不应重建，build %d 次", builds.Load())
	}
	s.apply(map[string]string{"UEBA_LEARNING_DAYS": "3", "SUPPRESSION_RETRO_CLOSE_MINUTES": "0"})
	waitFor(t, func() bool { return builds.Load() == 2 })
	if runs.Load() != 1 {
		t.Fatal("关闭后不应再运行任务")
	}
	s.apply(map[string]string{"SUPPRESSION_RETRO_CLOSE_MINUTES": "5"})
	waitFor(t, func() bool { return runs.Load() == 2 })

	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("取消后应退出")
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal("等待超时")
}

// 登记表自洽：默认值本身要能通过校验，键不重复
func TestRegistryDefaultsValid(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range Registry {
		if seen[p.Key] {
			t.Errorf("重复登记 %s", p.Key)
		}
		seen[p.Key] = true
		if _, err := p.normalize(p.Default); err != nil {
			t.Errorf("%s 默认值不合法：%v", p.Key, err)
		}
	}
}
