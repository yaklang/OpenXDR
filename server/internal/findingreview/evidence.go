package findingreview

import (
	"cmp"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// 证据命令的分段判定。复核前命令已过 commandgate.ReadOnly，这里只防模型拿主机信息或自己回显的文字当证据，宁严勿松。
var (
	// 主机基本信息：可以和真正的检查放在一起，但不能单独成为证据
	basicPrograms = map[string]bool{"date": true, "hostname": true, "uname": true, "echo": true, "printf": true, "true": true, "pwd": true, "whoami": true, "id": true}
	// 包装程序：后面哪个词才是真正的程序取决于各自的选项，分不清就把其后每个词都当候选
	wrapperPrograms = map[string]bool{"time": true, "command": true, "builtin": true, "exec": true, "env": true, "sudo": true, "doas": true, "su": true, "runuser": true,
		"nice": true, "ionice": true, "timeout": true, "nohup": true, "stdbuf": true, "setsid": true, "taskset": true, "chroot": true, "flock": true, "xargs": true, "watch": true, "busybox": true}
	shellKeywords = map[string]bool{"!": true, "{": true, "}": true, "if": true, "then": true, "else": true, "elif": true, "fi": true, "do": true, "done": true, "while": true, "until": true,
		"for": true, "case": true, "esac": true, "function": true}
	assignWord = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
	unquote    = strings.NewReplacer(`'`, "", `"`, "", `\`, "")

	// plainEcho 写死内容的 echo：输出就是这些字，只允许带 $?。变量、反斜杠、通配、重定向、-n / -e 都不认
	plainEcho = regexp.MustCompile(`^echo((?:\s+(?:'[^'\\]*'|"(?:[^"$\x60\\]|\$\?)*"|\$\?|[\pL\pN_=.:,/@%+#：，。-])+)*)\s*$`)
	echoFlag  = regexp.MustCompile(`^\s*['"]?-[neE]+['"]?(?:\s|$)`)
	hasWord   = regexp.MustCompile(`[\pL\pN]`)
)

// provable 返回 stdout 里能当证据的部分（空白已压缩）：echo 写出的文字都挖掉，换成引文里不会有的分隔符，
// 和真实输出拼在同一行也取不到。命令没有主机基本信息以外的检查，或回显的内容说不准，ok 为 false
func provable(cmd, stdout string) (real string, ok bool) {
	// && 与 || 隔开的是各自独立的语句，单个 | 与 & 留在语句里：接了管道的回显会被改写，说不准
	lines := strings.FieldsFunc(strings.NewReplacer("&&", ";", "||", ";").Replace(cmd), func(r rune) bool { return r == ';' || r == '\n' })
	var literals []string
	checked, echoed, grouped := false, false, false
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if m := plainEcho.FindStringSubmatch(line); m != nil && !echoFlag.MatchString(m[1]) {
			echoed = true
			literals = append(literals, squash(unquote.Replace(m[1])))
			continue
		}
		grouped = grouped || startsGroup(line)
		for _, seg := range strings.FieldsFunc(line, func(r rune) bool { return strings.ContainsRune("|&()`", r) }) {
			programs := segmentPrograms(strings.Fields(unquote.Replace(seg)))
			if slices.Contains(programs, "echo") || slices.Contains(programs, "printf") || (slices.Contains(programs, "cat") && strings.Contains(seg, "<<")) {
				return "", false
			}
			checked = checked || len(programs) > 0 && !slices.ContainsFunc(programs, func(p string) bool { return basicPrograms[p] })
		}
	}
	// 回显放在代码块里时，块外的管道或重定向能改写它；exec、eval、alias 之类也会改变后面 echo 的去向
	if !checked || echoed && grouped {
		return "", false
	}
	real = squash(stdout)
	// 先挖长的，免得短的先把长的拆碎
	slices.SortFunc(literals, func(a, b string) int { return cmp.Compare(len(b), len(a)) })
	for _, lit := range literals {
		// 只有 ---、=== 的分隔线证明不了什么，不挖
		if hasWord.MatchString(lit) || strings.Contains(lit, "$?") {
			pattern := strings.ReplaceAll(regexp.QuoteMeta(lit), `\$\?`, `(?:\$\?|\d{1,3})`)
			real = regexp.MustCompile(pattern).ReplaceAllLiteralString(real, "\x00")
		}
	}
	return real, true
}

// startsGroup 语句以代码块、子 shell、函数或会影响后续语句的内建命令开头（或收尾）
func startsGroup(line string) bool {
	if line == "" {
		return false
	}
	if strings.ContainsRune("(){}`", rune(line[0])) || strings.Contains(line, "$(") || strings.Contains(line, "`") || strings.Contains(line, "()") {
		return true
	}
	first := unquote.Replace(strings.Fields(line)[0])
	return shellKeywords[first] || slices.Contains([]string{"exec", "eval", "alias", "trap", "source", ".", "set", "shopt", "enable"}, first)
}

// segmentPrograms 一段里可能被执行的程序名：跳过前置环境变量赋值与 shell 关键字取第一个词；
// 遇到包装程序时其后所有非选项词都算候选
func segmentPrograms(words []string) []string {
	var out []string
	wrapped := false
	for _, w := range words {
		base := filepath.Base(w)
		switch {
		case wrapperPrograms[base]:
			wrapped = true
		case assignWord.MatchString(w) || shellKeywords[w] || (wrapped && strings.HasPrefix(w, "-")):
		case wrapped:
			out = append(out, base)
		default:
			return []string{base}
		}
	}
	return out
}
