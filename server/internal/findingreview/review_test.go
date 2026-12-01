package findingreview

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"openxdr/server/ent"
	"openxdr/server/internal/clockskew"
	"openxdr/server/internal/findings"
	"openxdr/server/internal/modelroute"
)

func TestFindingReviewGroundedProofs(t *testing.T) {
	id := uuid.New()
	cmd, out := "systemctl show app.service -p ActiveState -p SubState", "ActiveState=active\nSubState=running\n"
	c := &ent.Command{ID: id, Cmd: &cmd, Stdout: &out}
	good := fmt.Sprintf(`{"approve":true,"reason":"原失败服务已恢复运行","proofs":[{"command_id":"%s","quote":"ActiveState=active"}]}`, id)
	if ok, reason, err := validate(good, []*ent.Command{c}); err != nil || !ok || !strings.Contains(reason, "ActiveState=active") {
		t.Fatalf("%v %s %v", ok, reason, err)
	}
	for _, bad := range []string{
		`{"approve":true,"reason":"looks good","proofs":[]}`,
		strings.Replace(good, "ActiveState=active", "ActiveState=failed", 1),
		strings.Replace(good, id.String(), uuid.NewString(), 1),
		strings.Replace(good, "ActiveState=active", "active", 1),
		good + ` {"approve":true}`,
		strings.Replace(good, `"reason":`, `"extra":1,"reason":`, 1),
	} {
		if ok, _, err := validate(bad, []*ent.Command{c}); err == nil && ok {
			t.Errorf("accepted %s", bad)
		}
	}
	// 按列对齐的输出：引文空格数与原文不同仍算命中，换了内容不算
	ss, listen := "ss -tlnH", "LISTEN 0      4096               *:80               *:*    users:((\"caddy\",pid=1,fd=68))\n"
	col := &ent.Command{ID: id, Cmd: &ss, Stdout: &listen}
	spaced := fmt.Sprintf(`{"approve":true,"reason":"80 端口由 caddy 监听","proofs":[{"command_id":"%s","quote":"LISTEN 0 4096 *:80 *:*"}]}`, id)
	if ok, _, err := validate(spaced, []*ent.Command{col}); err != nil || !ok {
		t.Fatalf("空白数量不同的连续原文应命中：%v %v", ok, err)
	}
	if ok, _, err := validate(strings.Replace(spaced, "*:80", "*:8080", 1), []*ent.Command{col}); err == nil && ok {
		t.Fatal("内容不同的引文不应命中")
	}
	// 一条指令的输出里取两段引文是常态（一条 systemctl show 同时证明两个单元）
	twice := fmt.Sprintf(`{"approve":true,"reason":"服务恢复","proofs":[{"command_id":"%s","quote":"ActiveState=active"},{"command_id":"%s","quote":"SubState=running"}]}`, id, id)
	if ok, _, err := validate(twice, []*ent.Command{c}); err != nil || !ok {
		t.Fatalf("同一条指令的两段引文应被接受：%v %v", ok, err)
	}
	date := "/usr/bin/date"
	c.Cmd = &date
	if ok, _, err := validate(good, []*ent.Command{c}); err == nil || ok {
		t.Fatal("host metadata accepted")
	}
}

func TestFindingReviewerRealModelAndIndependentContext(t *testing.T) {
	now := time.Now()
	asset := uuid.New()
	id := uuid.New()
	cmd, out := "df -P /", "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/root 100000 60000 40000 60% /\n"
	code := int32(0)
	c := &ent.Command{ID: id, AssetID: asset, Kind: "exec", Status: "succeeded", Cmd: &cmd, Stdout: &out, ExitCode: &code, CreatedAt: now, CompletedAt: &now}
	f := &ent.Finding{ID: uuid.New(), AssetID: asset, Key: "disk-full", Title: "本轮模型改写为正常", Detail: "无异常", Work: json.RawMessage(`{"original_title":"根分区96%","original_problem":"根分区空间不足"}`)}
	session := &ent.AgentSession{CreatedAt: now, Model: "stale-model"}
	current := "real-model-a"
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Model    string `json:"model"`
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Model != current || len(body.Messages) != 2 || !strings.Contains(body.Messages[1].Content, "根分区96%") || !strings.Contains(body.Messages[1].Content, cmd) {
			t.Errorf("incorrect review material %+v", body)
		}
		calls++
		reply := fmt.Sprintf(`{"approve":true,"reason":"根分区使用率已降为60%%，有40%%余量","proofs":[{"command_id":"%s","quote":"/dev/root 100000 60000 40000 60%% /"}]}`, id)
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"content": reply}, "finish_reason": "stop"}}})
	}))
	defer server.Close()
	reviewer := &Reviewer{Endpoint: func() (string, string, string) { return server.URL, "", current }}
	for _, model := range []string{"real-model-a", "real-model-b"} {
		current = model
		ok, _, err := reviewer.Review(context.Background(), session, f, []*ent.Command{c}, findings.Resolution{})
		if err != nil || !ok {
			t.Fatalf("%v %v", ok, err)
		}
	}
	// 时钟偏斜容差内（session.CreatedAt - 2s）放行，超出容差（session.CreatedAt - 10s）在调用模型前拒绝。
	c.CreatedAt = session.CreatedAt.Add(-2 * time.Second)
	if ok, _, err := reviewer.Review(context.Background(), session, f, []*ent.Command{c}, findings.Resolution{}); err != nil || !ok || calls != 3 {
		t.Fatalf("容差内复查指令被拒: ok=%v calls=%d err=%v", ok, calls, err)
	}
	c.CreatedAt = session.CreatedAt.Add(-clockskew.Max - 5*time.Second)
	if ok, _, err := reviewer.Review(context.Background(), session, f, []*ent.Command{c}, findings.Resolution{}); err == nil || ok || calls != 3 {
		t.Fatalf("超出容差下界的复查指令未被拒绝: ok=%v calls=%d err=%v", ok, calls, err)
	}
	c.CreatedAt = now
	c.Status = "unknown"
	if ok, _, err := reviewer.Review(context.Background(), session, f, []*ent.Command{c}, findings.Resolution{}); err == nil || ok {
		t.Fatal("unknown proof accepted")
	}
	if calls != 3 {
		t.Fatalf("invalid proof reached model, calls %d", calls)
	}
	current = ""
	c.Status = "succeeded"
	if ok, _, err := reviewer.Review(context.Background(), session, f, []*ent.Command{c}, findings.Resolution{}); err == nil || ok {
		t.Fatal("empty model accepted")
	}
}

func TestFindingReviewerFallbackEndpointsAndTimeout(t *testing.T) {
	now := time.Now()
	asset := uuid.New()
	id := uuid.New()
	cmd, out := "df -P /", "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/root 100000 60000 40000 60% /\n"
	code := int32(0)
	c := &ent.Command{ID: id, AssetID: asset, Kind: "exec", Status: "succeeded", Cmd: &cmd, Stdout: &out, ExitCode: &code, CreatedAt: now, CompletedAt: &now}
	f := &ent.Finding{ID: uuid.New(), AssetID: asset, Key: "disk-full", Title: "根分区满", Detail: "根分区 96%"}
	session := &ent.AgentSession{CreatedAt: now, Model: "primary"}

	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream 503", http.StatusServiceUnavailable)
	}))
	defer primary.Close()

	backup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer backup-key" {
			t.Errorf("备用端点密钥错误: %q", r.Header.Get("Authorization"))
		}
		reply := fmt.Sprintf(`{"approve":true,"reason":"根分区使用率已降为60%%","proofs":[{"command_id":"%s","quote":"/dev/root 100000 60000 40000 60%% /"}]}`, id)
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"content": reply}, "finish_reason": "stop"}}})
	}))
	defer backup.Close()

	reviewer := &Reviewer{
		Endpoint: func() (string, string, string) { return primary.URL, "primary-key", "primary-model" },
		FallbackEndpoints: func() []modelroute.Endpoint {
			return []modelroute.Endpoint{{BaseURL: backup.URL, APIKey: "backup-key", Model: "backup-model"}}
		},
		Timeout: 5 * time.Second,
	}
	ok, _, err := reviewer.Review(context.Background(), session, f, []*ent.Command{c}, findings.Resolution{})
	if err != nil || !ok {
		t.Fatalf("主端点 503 后应回退备用端点并通过: ok=%v err=%v", ok, err)
	}

	// 可配置 Timeout 生效
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer slow.Close()
	slowReviewer := &Reviewer{
		Endpoint: func() (string, string, string) { return slow.URL, "", "slow-model" },
		Timeout:  50 * time.Millisecond,
	}
	if ok, _, err := slowReviewer.Review(context.Background(), session, f, []*ent.Command{c}, findings.Resolution{}); err == nil || ok {
		t.Fatal("超时配置未生效")
	}
}

// 截断的批准不采用，也不重问：再问一次只会再截断
func TestFindingReviewerTruncatedReplyNotRetried(t *testing.T) {
	now, asset, id := time.Now(), uuid.New(), uuid.New()
	cmd, out := "df -P /", "/dev/root 100000 60000 40000 60% /\n"
	code := int32(0)
	c := &ent.Command{ID: id, AssetID: asset, Kind: "exec", Status: "succeeded", Cmd: &cmd, Stdout: &out, ExitCode: &code, CreatedAt: now, CompletedAt: &now}
	f := &ent.Finding{ID: uuid.New(), AssetID: asset, Key: "disk-full", Title: "根分区96%", Detail: "空间不足", Work: json.RawMessage(`{"original_title":"根分区96%","original_problem":"根分区空间不足"}`)}
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		reply := fmt.Sprintf(`{"approve":true,"reason":"根分区使用率已降为60%%","proofs":[{"command_id":"%s","quote":"/dev/root 100000 60000 40000 60%% /"}]}`, id)
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"content": reply}, "finish_reason": "length"}}})
	}))
	defer server.Close()
	r := &Reviewer{Endpoint: func() (string, string, string) { return server.URL, "", "m" }}
	ok, _, err := r.Review(context.Background(), &ent.AgentSession{CreatedAt: now, Model: "m"}, f, []*ent.Command{c}, findings.Resolution{})
	if ok || err == nil || !strings.Contains(err.Error(), "截断") || calls != 1 {
		t.Fatalf("截断的批准不应采用或重问：%v %v 调用 %d 次", ok, err, calls)
	}
}

// 只有主机信息、或回显内容说不准的命令不能当证据
func TestProvableRejects(t *testing.T) {
	for _, cmd := range []string{
		"", "date", "/usr/bin/date", "LC_ALL=C date; hostname", "uname -a | true", "echo 只有回显",
		"echo 'Active: active (running)' | cat", "ls; echo active | tr a b", "ls; printf 'ActiveState=active\\n'",
		"timeout 5 echo ActiveState=active", "nice -n 10 echo ok", "sudo -u x echo ok", "env FOO=1 /bin/echo ok",
		"command echo ok", `"echo" ok; ls`, `e'ch'o ok; ls`, "systemctl status $(echo x)", "ls `echo x`",
		"cat <<EOF\nActiveState=active\nEOF", "cat <<<'ActiveState=active'; ls",
		"a=active; echo $a; ls", `echo "x $a"; ls`, `echo act\\151ve; ls`, "echo -e 'x'; ls", "echo -n active; ls", "echo *; ls", "echo a > /dev/null; ls", "echo a & ls",
		"ls; { true; echo a; } | tr a b", "ls; (true; echo a\n) | tr a b", "ls; if true; then\necho a\nfi | tr a b", "ls; for i in 1; do\necho a\ndone | tr a b",
		"x=$(true\necho a\n); ls", "f() { true\necho a\n}; f | tr a b; ls", "exec 2>&1; echo a; ls", "eval ls; echo a",
	} {
		if real, ok := provable(cmd, "ActiveState=active"); ok {
			t.Errorf("应拒绝：%q（得到 %q）", cmd, real)
		}
	}
}

// 真正的检查可以带标题与退出码，但 echo 写出的文字取不到，和真实输出拼在一行也一样
func TestProvableStripsEcho(t *testing.T) {
	for _, c := range []struct {
		cmd, stdout, quote string
		want               bool
	}{
		{"systemctl show app.service -p ActiveState", "ActiveState=active\n", "ActiveState=active", true},
		{"LC_ALL=C systemctl status app", "Active: active (running)", "Active: active (running)", true},
		{"df -P / | tail -1", "/dev/sda1 60%", "/dev/sda1 60%", true},
		{"timeout 5 systemctl is-active app; cat /etc/os-release; ss -tlnH | grep :80", "LISTEN *:80", "LISTEN *:80", true},
		{"echo '== disk'; df -h /", "== disk\n/dev/sda1 60% /\n", "/dev/sda1 60% /", true},
		{"echo '== disk'; df -h /", "== disk\n/dev/sda1 60% /\n", "== disk", false},
		{"df -h / && echo --- && free -m", "/dev/sda1 60% /\n---\nMem: 100", "/dev/sda1 60% / --- Mem: 100", true},
		{"echo == 磁盘 ==; df -h / | awk '{print $5}'", "== 磁盘 ==\nUse% 60%", "Use% 60%", true},
		{"systemctl is-active app; echo rc=$?", "active\nrc=0", "active rc=0", false},
		{`systemctl show app -p ActiveState; echo "exit: $?"`, "ActiveState=active\nexit: 0", "ActiveState=active", true},
		{"systemctl is-active app; echo 'ok $?'", "inactive\nok $?", "ok $?", false},
		{"ls /x || echo ActiveState=active", "ActiveState=active", "ActiveState=active", false},
		{"cat /tmp/no-newline; echo service is active", "app service is active", "app service is active", false},
		{"cat /tmp/no-newline; echo service is active", "app service is active", "p service is", false},
		{"ls; echo is; echo service is active", "service is active\nis", "service is active", false},
	} {
		real, ok := provable(c.cmd, c.stdout)
		if !ok {
			t.Errorf("命令应可用：%q", c.cmd)
			continue
		}
		if got := strings.Contains(real, squash(c.quote)); got != c.want {
			t.Errorf("%q 引用 %q 应为 %v，剩余输出 %q", c.cmd, c.quote, c.want, real)
		}
	}
}
