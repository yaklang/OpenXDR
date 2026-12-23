//go:build integration

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "--queueleader-child" {
		os.Args = os.Args[1:]
		main()
		return
	}
	os.Exit(m.Run())
}

// 使用临时 NATS 转发请求，JetStream 管理应答由各用例控制，便于稳定重现两次查询之间发生的选举。
func planBroker(t *testing.T) *nats.Conn {
	t.Helper()
	binary, err := exec.LookPath("nats-server")
	if err != nil {
		t.Skip("未安装 nats-server")
	}
	dir := t.TempDir()
	cmd := exec.Command(binary, "-a", "127.0.0.1", "-p", "-1", "--ports_file_dir", dir)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	path := filepath.Join(dir, fmt.Sprintf("%s_%d.ports", filepath.Base(binary), cmd.Process.Pid))
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		data, err := os.ReadFile(path)
		var ports struct {
			NATS []string `json:"nats"`
		}
		if err == nil && json.Unmarshal(data, &ports) == nil && len(ports.NATS) > 0 {
			nc, err := nats.Connect(ports.NATS[0], nats.Timeout(time.Second))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(nc.Close)
			return nc
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("临时 NATS 未发布客户端端口")
	return nil
}

func TestQueueLeaderPlanProtocol(t *testing.T) {
	nc := planBroker(t)
	const si = "$JS.API.STREAM.INFO.OPENXDR_EVENTS"
	const ci = "$JS.API.CONSUMER.INFO.OPENXDR_EVENTS.ingest-00"
	const sm = "$JS.API.STREAM.LEADER.STEPDOWN.OPENXDR_EVENTS"
	const cm = "$JS.API.CONSUMER.LEADER.STEPDOWN.OPENXDR_EVENTS.ingest-00"
	type reply struct{ subject, body string }
	const source = `{"leader":"source","replicas":[{"name":"target","current":true}]}`
	const target = `{"leader":"target"}`
	const offline = `{"leader":"source","replicas":[{"name":"target","current":true,"offline":true}]}`
	streamInfo := func(shards string, cluster string) reply {
		return reply{si, `{"config":{"description":"OpenXDR events; shards=` + shards + `"},"cluster":` + cluster + `}`}
	}
	consumer := func(cluster string) reply { return reply{ci, `{"name":"ingest-00","cluster":` + cluster + `}`} }
	s, c := streamInfo("1", source), consumer(source)
	moved, cmoved := streamInfo("1", target), consumer(target)
	// 连接器独立通道排在分片之后，同样要核对和迁移
	const li = "$JS.API.CONSUMER.INFO.OPENXDR_EVENTS.ingest-connector"
	const lm = "$JS.API.CONSUMER.LEADER.STEPDOWN.OPENXDR_EVENTS.ingest-connector"
	lane := func(cluster string) reply { return reply{li, `{"name":"ingest-connector","cluster":` + cluster + `}`} }
	l, lmoved := lane(source), lane(target)
	denied := `{"error":{"code":503,"description":"fixture unavailable"}}`
	success := `{"success":true}`
	for _, tc := range []struct {
		name    string
		apply   bool
		replies []reply
		status  int
		want    string
	}{
		{"预览不投递迁移", false, []reply{s, c, lmoved}, 0, cm + ": source -> target"},
		{"只预览尚未迁走的对象", false, []reply{moved, c, lmoved}, 0, cm + ": source -> target"},
		{"流与消费者全部迁移并核验", true, []reply{s, c, lmoved, s, {sm, success}, moved, c, {cm, success}, cmoved}, 0, "已验证 Leader: target"},
		{"已迁走的流不重复投递", true, []reply{moved, c, lmoved, c, {cm, success}, cmoved}, 0, "已验证 Leader: target"},
		{"连接器通道一并迁移", true, []reply{moved, cmoved, l, l, {lm, success}, lmoved}, 0, lm + ": source -> target"},
		{"连接器通道目标离线不迁流", true, []reply{s, c, lane(offline)}, 1, "不是已同步的在线副本"},
		{"流信息查询失败", true, []reply{{si, denied}}, 1, "fixture unavailable"},
		{"缺少分片数", true, []reply{streamInfo("unknown", source)}, 1, "无法确认事件流分片数"},
		{"零分片", true, []reply{streamInfo("0", source)}, 1, "无法确认事件流分片数"},
		{"超过分片上限", true, []reply{streamInfo("257", source)}, 1, "无法确认事件流分片数"},
		{"消费者读取失败不迁流", true, []reply{s, {ci, denied}}, 1, "fixture unavailable"},
		{"消费者目标离线不迁流", true, []reply{s, consumer(offline), lmoved}, 1, "不是已同步的在线副本"},
		{"执行前已换主", true, []reply{s, c, lmoved, moved}, 1, "Leader 已变化"},
		{"执行前失去同步", true, []reply{s, c, lmoved, streamInfo("1", offline)}, 1, "不是已同步的在线副本"},
		{"执行前流查询失败", true, []reply{s, c, lmoved, {si, denied}}, 1, "fixture unavailable"},
		{"执行前消费者查询失败", true, []reply{moved, c, lmoved, {ci, denied}}, 1, "fixture unavailable"},
		{"迁移拒绝不继续", true, []reply{s, c, lmoved, s, {sm, denied}}, 1, "fixture unavailable"},
		{"迁移未确认不继续", true, []reply{s, c, lmoved, s, {sm, `{"success":false}`}}, 1, "迁移未确认成功"},
		{"无法解码回执不继续", true, []reply{s, c, lmoved, s, {sm, "{"}}, 1, "unexpected end"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			seen := 0
			sub, err := nc.Subscribe("$JS.API.>", func(m *nats.Msg) {
				mu.Lock()
				defer mu.Unlock()
				seen++
				if seen > len(tc.replies) || m.Subject != tc.replies[seen-1].subject {
					t.Errorf("第 %d 次请求意外访问 %s", seen, m.Subject)
					_ = m.Respond([]byte(denied))
					return
				}
				if m.Subject == sm || m.Subject == cm || m.Subject == lm {
					var payload struct{ Placement struct{ Preferred string } }
					if err := json.Unmarshal(m.Data, &payload); err != nil || payload.Placement.Preferred != "target" {
						t.Errorf("迁移目标错误：%s", m.Data)
					}
				}
				if err := m.Respond([]byte(tc.replies[seen-1].body)); err != nil {
					t.Error(err)
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			defer sub.Unsubscribe()
			if err := nc.Flush(); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
			defer cancel()
			args := []string{"--queueleader-child", "-url", nc.ConnectedUrl(), "-from", "source", "-to", "target"}
			if tc.apply {
				args = append(args, "-apply")
			}
			out, err := exec.CommandContext(ctx, os.Args[0], args...).CombinedOutput()
			code := 0
			if err != nil {
				var e *exec.ExitError
				if !errors.As(err, &e) {
					t.Fatal(err)
				}
				code = e.ExitCode()
			}
			mu.Lock()
			defer mu.Unlock()
			if code != tc.status || seen != len(tc.replies) || !strings.Contains(string(out), tc.want) {
				t.Fatalf("退出 %d，请求 %d/%d，输出 %s", code, seen, len(tc.replies), out)
			}
		})
	}
}
