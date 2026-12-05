package suppress

import (
	"strings"
	"testing"

	"github.com/google/uuid"
)

func cmdEvent(cmd string) map[string]any {
	return map[string]any{"process": map[string]any{"cmd_line": cmd}}
}

// tokens：词数相等、逐词相等才命中，* 只顶一个词；拼接、增减参数、截断都不命中
func TestTokensMatch(t *testing.T) {
	cases := []struct {
		tpl, cmd string
		want     bool
	}{
		{"cp /etc/locale.conf /tmp/x", "cp /etc/locale.conf /tmp/x", true},
		{"cp /etc/locale.conf /tmp/x", "CP  /etc/locale.conf   /tmp/x", true},
		{"cp /etc/locale.conf /tmp/x", "cp /etc/shadow /tmp/x # /etc/locale.conf", false},
		{"cp /etc/locale.conf /tmp/x", "cp /etc/locale.conf /tmp/x /etc/shadow", false},
		{"cp /etc/locale.conf /tmp/x", "cp /etc/locale.conf", false},
		{"nc -z 127.0.0.1 *", "nc -z 127.0.0.1 80", true},
		{"nc -z 127.0.0.1 *", "nc -z 127.0.0.1 80 443", false},
		{"nc -z 127.0.0.1 *", "nc -z 10.0.0.5 80", false},
		{"nc -z 127.0.0.1 *", "nc -z 127.0.0.1 80 …", false},
		{"cp /etc/locale.conf /tmp/x", "cp /etc/locale.conf /tmp/x …", false},
		{"sleep *", "sleep 5…", false},
		{`"C:\Program Files\App\app.exe" --update *`, `"C:\Program Files\App\app.exe" --update 1.2.3`, true},
		{`"C:\Program Files\App\app.exe" --update *`, `"C:\Program Files\App\app.exe" --update 1.2.3 & calc.exe`, false},
		{`cmd.exe /c echo ok`, `cmd.exe /c echo ok & whoami`, false},
		// * 只顶安全词：引号、shell 元字符、反斜杠都不行
		{"curl -s *", "curl -s http://10.0.0.1:8080/health?x=1", false},
		{"curl -s *", "curl -s http://10.0.0.1:8080/health", true},
		{"echo *", "echo $(id)", false},
		{"echo *", "echo a;id", false},
		{"echo *", "echo 'x'", false},
		{"echo *", `echo C:\x`, false},
		{"echo *", "echo a|b", false},
		{"echo *", "echo user@host:/p=1,2+3%4", true},
	}
	for _, c := range cases {
		conds := []Condition{{Field: "process.cmd_line", Op: "tokens", Value: c.tpl}}
		if got := Matches(conds, cmdEvent(c.cmd)); got != c.want {
			t.Errorf("tokens %q vs %q = %v, want %v", c.tpl, c.cmd, got, c.want)
		}
	}
}

// 父进程字段与多跳祖先（ancestor.cmd_line）走同一套 tokens 匹配
func TestTokensLineage(t *testing.T) {
	raw := map[string]any{"process": map[string]any{
		"cmd_line":       "uname -m",
		"parent_process": map[string]any{"cmd_line": "node /app/vite.js build"},
	}}
	parent := []Condition{{Field: "process.parent_process.cmd_line", Op: "tokens", Value: "node * build"}}
	if !Matches(parent, raw) {
		t.Error("父进程命令行按词应命中")
	}
	anc := []Condition{{Field: "ancestor.cmd_line", Op: "tokens", Value: "node * build"}}
	if !Matches(anc, raw) {
		t.Error("缺省血缘（内嵌父进程）上应命中")
	}
	lineage := []map[string]any{{"cmd_line": "bash -c x"}, {"cmd_line": "node /app/vite.js build # evil"}}
	if MatchesWithLineage(anc, raw, lineage) {
		t.Error("祖先命令行多一个词不应命中")
	}
	lineage = append(lineage, map[string]any{"cmd_line": "node /srv/x.js build"})
	if !MatchesWithLineage(anc, raw, lineage) {
		t.Error("任一祖先对得上应命中")
	}
	// agent 登记里父进程命令行截到 1024 字节、不加标记：到了上限就当看不全
	long := "node " + strings.Repeat("a", parentCmdLineMax-11) + " build"
	raw["process"].(map[string]any)["parent_process"] = map[string]any{"cmd_line": long}
	if len(long) < parentCmdLineMax-3 || Matches(parent, raw) || Matches(anc, raw) {
		t.Error("父进程命令行到截断上限不应命中")
	}
	short := "node " + strings.Repeat("a", parentCmdLineMax-20) + " build"
	raw["process"].(map[string]any)["parent_process"] = map[string]any{"cmd_line": short}
	if !Matches(parent, raw) {
		t.Error("没到截断上限的父进程命令行应命中")
	}
	if !Matches([]Condition{{Field: "process.cmd_line", Op: "tokens", Value: "x *"}}, cmdEvent("x "+strings.Repeat("b", 2000))) {
		t.Error("进程自己的命令行不受父进程截断上限限制")
	}
}

func TestTokensCover(t *testing.T) {
	for _, c := range []struct {
		tpl, other string
		want       bool
	}{
		{"nc -z 127.0.0.1 *", "nc -z 127.0.0.1 80", true},
		{"nc -z 127.0.0.1 *", "NC -z 127.0.0.1 *", true}, // 匹配不区分大小写，覆盖判定同一口径
		{"nc -z * *", "nc -z 127.0.0.1 *", true},
		{"nc -z 127.0.0.1 *", "nc -z * 80", false},
		{"nc -z 127.0.0.1 *", "nc -z 127.0.0.1 80 81", false},
		{"echo *", "echo $(id)", false},
		{"echo *", "echo x …", false},
	} {
		if got := TokensCover(c.tpl, c.other); got != c.want {
			t.Errorf("TokensCover(%q, %q) = %v, want %v", c.tpl, c.other, got, c.want)
		}
	}
}

func TestValidateTokensAndBypass(t *testing.T) {
	nc := Condition{Field: "process.file.path", Op: "equals", Value: "/usr/bin/nc"}
	good := [][]Condition{
		{{Field: "process.cmd_line", Op: "tokens", Value: "nc -z 127.0.0.1 *"}, nc},
		{{Field: "process.cmd_line", Op: "tokens", Value: "bash -c /opt/run.sh"}, {Field: "process.file.path", Op: "equals", Value: "/usr/bin/bash"}},
		{{Field: "process.parent_process.cmd_line", Op: "tokens", Value: "node * build"}, {Field: "process.parent_process.file.path", Op: "equals", Value: "/usr/bin/node"}},
		{{Field: "process.cmd_line", Op: "equals", Value: "cp /etc/locale.conf /tmp/x"}},
		{{Field: "process.file.path", Op: "endswith", Value: "/app"}},
		{{Field: "query.hostname", Op: "contains", Value: "example"}},
		{{Field: "process.cmd_line", Op: "tokens", Value: "tar -xzf *"}, {Field: "process.file.path", Op: "equals", Value: "/usr/bin/tar"}},
	}
	for _, c := range good {
		if err := Validate(c); err != nil {
			t.Errorf("应接受 %+v: %v", c, err)
		}
	}
	bad := map[string][]Condition{
		"空模板":            {{Field: "process.cmd_line", Op: "tokens", Value: "   "}},
		"非命令行字段用 tokens": {{Field: "query.hostname", Op: "tokens", Value: "a.example.com"}},
		"首词 *":           {{Field: "process.cmd_line", Op: "tokens", Value: "* /etc/passwd"}},
		"全是 *":           {{Field: "process.cmd_line", Op: "tokens", Value: "* *"}},
		"bash -c *":      {{Field: "process.cmd_line", Op: "tokens", Value: "bash -c *"}},
		"bash -lc *":     {{Field: "process.cmd_line", Op: "tokens", Value: "/bin/bash -lc *"}},
		"python -c *":    {{Field: "process.cmd_line", Op: "tokens", Value: "python3 -c *"}},
		"perl -ne *":     {{Field: "process.cmd_line", Op: "tokens", Value: "perl -ne * /etc/x"}},
		"node --eval":    {{Field: "process.cmd_line", Op: "tokens", Value: "node --eval *"}},
		"cmd /c *":       {{Field: "process.cmd_line", Op: "tokens", Value: "cmd.exe /C *"}},
		"cmd /k *":       {{Field: "process.cmd_line", Op: "tokens", Value: "cmd.exe /k *"}},
		"ps -Command":    {{Field: "process.cmd_line", Op: "tokens", Value: "powershell.exe -NoProfile -Command *"}},
		"ps -enc":        {{Field: "process.cmd_line", Op: "tokens", Value: "powershell -ENC *"}},
		"ps -Encoded":    {{Field: "process.cmd_line", Op: "tokens", Value: "pwsh -EncodedCommand *"}},
		"ps -e":          {{Field: "process.cmd_line", Op: "tokens", Value: "powershell -e *"}},
		"eval *":         {{Field: "process.cmd_line", Op: "tokens", Value: "sh -x eval *"}},
		"cmd contains":   {{Field: "process.cmd_line", Op: "contains", Value: "/etc/locale.conf"}},
		"cmd endswith":   {{Field: "process.cmd_line", Op: "endswith", Value: "127.0.0.1 80"}},
		"父进程 contains":   {{Field: "process.parent_process.cmd_line", Op: "contains", Value: "x"}},
		"缺可执行路径":         {{Field: "process.cmd_line", Op: "tokens", Value: "nc -z 127.0.0.1 *"}},
		"路径不是 equals":    {{Field: "process.cmd_line", Op: "tokens", Value: "nc -z 127.0.0.1 *"}, {Field: "process.file.path", Op: "endswith", Value: "/nc"}},
		"路径层级不对":         {{Field: "process.parent_process.cmd_line", Op: "tokens", Value: "node * build"}, {Field: "process.file.path", Op: "equals", Value: "/usr/bin/node"}},
	}
	for name, c := range bad {
		if Validate(c) == nil {
			t.Errorf("%s 应被拒绝", name)
		}
	}
	if err := Validate([]Condition{{Field: "process.cmd_line", Op: "contains", Value: "x"}}); err == nil || !strings.Contains(err.Error(), "tokens") {
		t.Errorf("拒绝时应提示改用 tokens: %v", err)
	}
}

// 已有的命令行 contains 条件不再允许新建，但照常加载进索引生效（加载路径不校验）
func TestExistingCmdLineContainsStillLoads(t *testing.T) {
	conds := []Condition{{Field: "process.cmd_line", Op: "contains", Value: "/etc/locale.conf"}}
	if !AnyBypassable(conds) {
		t.Fatal("应识别为可绕过")
	}
	asset := ptr(fixAsset)
	e := []entry{{id: uuid.New(), assetID: asset, compiled: compileConditions(conds)}}
	if matchRule(e, "r", nil, true, asset, cmdEvent("sed -i s/x/y/ /etc/locale.conf"), nil, fixNow) == nil {
		t.Error("已有 contains 条件应照常抑制")
	}
}

// 自身命令行到了 agent 的截断上限就当看不全：用空白把尾巴挤出截断线不能混进模板
func TestTokensSelfTruncation(t *testing.T) {
	conds := []Condition{{Field: "process.cmd_line", Op: "tokens", Value: "bash -c /opt/a.sh"}}
	if !Matches(conds, cmdEvent("bash -c /opt/a.sh")) {
		t.Fatal("原样应命中")
	}
	padded := "bash -c /opt/a.sh" + strings.Repeat(" ", cmdLineMax)
	if Matches(conds, cmdEvent(padded[:cmdLineMax])) {
		t.Error("到截断上限的命令行不应命中")
	}
	if Matches(conds, cmdEvent("bash -c /opt/a.sh\n/opt/b.sh")) || Matches([]Condition{{Field: "process.cmd_line", Op: "tokens", Value: "sh -c /opt/a.sh /opt/b.sh"}}, cmdEvent("sh -c /opt/a.sh\n/opt/b.sh")) {
		t.Error("带换行的命令行不应命中")
	}
}

// * 不顶替脚本参数，也不顶替紧跟其后的代码
func TestTokensWildcardNeverCoversScript(t *testing.T) {
	for tpl, cmd := range map[string]string{
		"bash * *":           "bash -c /tmp/evil",
		"cmd.exe * *":        "cmd.exe /r evil.exe",
		"powershell.exe * *": "powershell.exe /e AAAA",
		"* a":                "x a",
	} {
		if Matches([]Condition{{Field: "process.cmd_line", Op: "tokens", Value: tpl}}, cmdEvent(cmd)) {
			t.Errorf("%q 不应命中 %q", tpl, cmd)
		}
	}
	if !Matches([]Condition{{Field: "process.cmd_line", Op: "tokens", Value: "bash * *"}}, cmdEvent("bash /opt/a.sh prod")) {
		t.Error("普通参数应命中")
	}
	for _, tpl := range []string{"cmd.exe /r *", "powershell.exe /e *"} {
		if ValidateTokens(tpl) == nil {
			t.Errorf("%q 应被拒绝", tpl)
		}
	}
}

func TestTokensCoverMatchesRuntime(t *testing.T) {
	for _, tc := range []struct {
		tpl, other string
		want       bool
	}{
		{"sh * foo", "sh -c foo", false},
		{"bash -c *", "bash -c /tmp/a.sh", false},
		{"nc -z 127.0.0.1 *", "nc -z 127.0.0.1\n443", false},
		{"* foo", "bar foo", false},
		{"bash * *", "bash /opt/a.sh prod", true},
		{"nc -z 127.0.0.1 *", "nc -z 127.0.0.1 *", true},
	} {
		if got := TokensCover(tc.tpl, tc.other); got != tc.want {
			t.Errorf("TokensCover(%q, %q) = %v, want %v", tc.tpl, tc.other, got, tc.want)
		}
	}
}
