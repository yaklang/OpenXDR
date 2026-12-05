package suppress

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"openxdr/server/ent/schema"
)

// Condition 抑制的字段条件，见 schema.SuppressCondition
type Condition = schema.SuppressCondition

// MaxConditions 人工与 AI 提议的抑制最多几个字段条件
const MaxConditions = 3

// MaxBuiltinConditions 内置良性链最多几个字段条件（需同时约束可执行路径、父进程与多跳祖先）
const MaxBuiltinConditions = 12

// MaxConditionGroup ancestor 分组编号上限
const MaxConditionGroup = 8

const ancestorPrefix = "ancestor."

var fieldPath = regexp.MustCompile(`^[a-z_][a-z0-9_]*(\.[a-z_][a-z0-9_]*){0,5}$`)

var builtinOps = map[string]bool{
	"equals":       true,
	"contains":     true,
	"startswith":   true,
	"endswith":     true,
	"in":           true,
	"not_contains": true,
	"regex":        true,
}

// Validate 校验人工或 AI 新建、提议的字段条件：字段是事件体的 dot path，op 只认 equals / contains / endswith / tokens，值 1–500 字。
// 命令行字段上的 contains / endswith 可被拼接绕过（Bypassable），新建一律拒绝；已有的照常加载生效，加载路径不调这里
func Validate(conds []Condition) error {
	if len(conds) > MaxConditions {
		return fmt.Errorf("字段条件最多 %d 个", MaxConditions)
	}
	for _, c := range conds {
		if strings.HasPrefix(c.Field, ancestorPrefix) || !fieldPath.MatchString(c.Field) {
			return fmt.Errorf("字段 %q 不是事件体的 dot path（如 query.hostname、process.cmd_line）", c.Field)
		}
		if c.Op != "equals" && c.Op != "contains" && c.Op != "endswith" && c.Op != "tokens" {
			return errors.New("op 只能是 equals / contains / endswith / tokens")
		}
		if len(c.Values) > 0 || c.Group != 0 {
			return errors.New("仅内置良性链支持多值或祖先分组条件")
		}
		if n := utf8.RuneCountInString(c.Value); n == 0 || n > 500 {
			return errors.New("条件值须为 1–500 字")
		}
		if Bypassable(c) {
			return fmt.Errorf("命令行字段 %s 不能用 %s：在命令里拼一句同样的片段就能绕过，请改用 equals（整条命令）或 tokens（按词匹配，* 代表任意一个词）", c.Field, c.Op)
		}
		if c.Op == "tokens" {
			if !isCmdLine(c.Field) {
				return fmt.Errorf("tokens 只用于命令行字段（如 process.cmd_line），%s 请用 equals", c.Field)
			}
			if err := ValidateTokens(c.Value); err != nil {
				return err
			}
			// argv[0] 可用 exec -a 伪造，光比命令行不够：同一进程的可执行路径也要钉死
			image := ImageFieldOf(c.Field)
			if !slices.ContainsFunc(conds, func(o Condition) bool { return o.Field == image && o.Op == "equals" }) {
				return fmt.Errorf("tokens 条件要和同一进程的 %s equals 条件一起用（命令行首词可以伪造）", image)
			}
		}
	}
	return nil
}

// ImageFieldOf 命令行字段对应的同一进程可执行路径字段：process.cmd_line → process.file.path
func ImageFieldOf(cmdField string) string {
	return strings.TrimSuffix(cmdField, "cmd_line") + "file.path"
}

// Bypassable 命令行字段上的子串条件：攻击者在命令里加一句注释或无用参数带上这段片段，就能让规则在这台主机上失声
func Bypassable(c Condition) bool {
	return isCmdLine(c.Field) && (c.Op == "contains" || c.Op == "endswith")
}

func isCmdLine(field string) bool {
	return field == "cmd_line" || strings.HasSuffix(field, ".cmd_line")
}

// AnyBypassable 条件里是否有可被拼接绕过的命令行子串条件
func AnyBypassable(conds []Condition) bool {
	return slices.ContainsFunc(conds, Bypassable)
}

// Wildcard tokens 模板里代表任意一个词的占位
const Wildcard = "*"

// ValidateTokens 校验 tokens 模板：至少一个词，首词（程序名）不能是 *，* 不能放在脚本参数（-c / -e / /c / -Command / eval 等）之后
func ValidateTokens(value string) error {
	words := strings.Fields(value)
	if len(words) == 0 {
		return errors.New("tokens 至少要有一个词")
	}
	if words[0] == Wildcard {
		return errors.New("tokens 首词是程序名，不能用 *")
	}
	for i := 1; i < len(words); i++ {
		if words[i] == Wildcard && ScriptFlag(words[i-1]) {
			return fmt.Errorf("tokens 里 %s 后面是要执行的脚本，不能用 *", words[i-1])
		}
	}
	return nil
}

// ScriptFlag 该词之后紧跟的是要执行的代码：sh/python 的 -c、perl/ruby/node 的 -e（含 -lc、-ne 这类合写）、--eval、su 的 --command、
// cmd 的 /c /k /r、PowerShell 的 -Command / -EncodedCommand 及其缩写（含 /e）、eval。宁可多认：误认只是不让在这里放 *
func ScriptFlag(word string) bool {
	w := strings.ToLower(word)
	if w == "eval" || w == "--eval" || w == "--command" {
		return true
	}
	name, dash := strings.CutPrefix(w, "-")
	if !dash {
		name, dash = strings.CutPrefix(w, "/")
		if dash && (name == "c" || name == "k" || name == "r" || name == "e") {
			return true
		}
	}
	if !dash || name == "" || strings.HasPrefix(name, "-") {
		return false
	}
	// PowerShell 参数名可缩写到不歧义的前缀
	if len(name) >= 2 && (strings.HasPrefix("command", name) || strings.HasPrefix("encodedcommand", name) || name == "ec") {
		return true
	}
	if w[0] != '-' || len(name) > 4 || strings.Trim(name, "abcdefghijklmnopqrstuvwxyz") != "" {
		return false
	}
	last := name[len(name)-1]
	return last == 'c' || last == 'e'
}

// parentCmdLineMax agent 进程登记里父进程命令行的截断上限（字节，按字符边界截、不加标记）：
// 父进程与祖先的命令行到了这个长度就当作看不全
const parentCmdLineMax = 1024

// cmdLineMax agent 进程事件里自身命令行的截断上限（字节，同样按字符边界截、不加标记）：
// 到了这个长度就当作看不全，否则用空白把尾巴挤出截断线就能混进模板
const cmdLineMax = 32 * 1024

// safeWord * 能顶替的词：不含空白、引号与 shell 元字符（; | & $ ` < > ( ) { } * ? \ 等）
var safeWord = regexp.MustCompile(`^[A-Za-z0-9._:/@=,+%-]*$`)

// tokensMatch 事件值按空白切词后与模板逐词相等，模板里的 * 匹配任意一个安全词，
// 但不顶替脚本参数（-c 等）本身，也不顶替紧跟其后的代码；
// 截断（末尾「…」）或带换行（一个参数里装了多条命令）的命令行一律不命中
func tokensMatch(want []string, v string) bool {
	if strings.HasSuffix(strings.TrimSpace(v), "…") || strings.ContainsAny(v, "\n\r") {
		return false
	}
	got := strings.Fields(v)
	if len(got) != len(want) || len(want) == 0 {
		return false
	}
	for i, w := range want {
		if w == Wildcard {
			if i == 0 || !safeWord.MatchString(got[i]) || ScriptFlag(got[i]) || ScriptFlag(got[i-1]) {
				return false
			}
		} else if w != got[i] {
			return false
		}
	}
	return true
}

// TokensCover tokens 模板 tpl 是否不比 other 窄：other 是 equals 的整条命令或另一个 tokens 模板，
// 凡 other 能压的命令行 tpl 都能压。条件编译时模板与事件值都转小写，匹配不区分大小写，这里同一口径
func TokensCover(tpl, other string) bool {
	if strings.HasSuffix(strings.TrimSpace(other), "…") || strings.ContainsAny(other, "\n\r") {
		return false
	}
	want, got := strings.Fields(strings.ToLower(tpl)), strings.Fields(strings.ToLower(other))
	if len(want) == 0 || len(want) != len(got) {
		return false
	}
	for i, w := range want {
		switch {
		case w == Wildcard:
			if i == 0 {
				return false
			}
			if got[i] != Wildcard && (!safeWord.MatchString(got[i]) || ScriptFlag(got[i]) || ScriptFlag(got[i-1])) {
				return false
			}
		case w != got[i]:
			return false
		}
	}
	return true
}

// parentCmdLine 字段取的是父进程或祖先的命令行（来自 agent 进程登记，超长时无标记截断）
func (c compiledCond) parentCmdLine() bool {
	return c.ancestor || strings.HasSuffix(c.field, "parent_process.cmd_line")
}

// ValidateBuiltin 校验内置良性链条件：必须至少包含可执行文件路径与血缘条件，禁止仅靠命令名或单字段放行
func ValidateBuiltin(conds []Condition) error {
	if len(conds) < 2 || len(conds) > MaxBuiltinConditions {
		return fmt.Errorf("内置良性链条件须为 2–%d 个，实际 %d 个", MaxBuiltinConditions, len(conds))
	}
	hasSelfExe := false
	hasLineageExe := false
	for i, c := range conds {
		sub, ancestor := strings.CutPrefix(c.Field, ancestorPrefix)
		target := c.Field
		if ancestor {
			target = sub
		}
		if !fieldPath.MatchString(target) {
			return fmt.Errorf("条件 #%d 字段 %q 不是合法 dot path", i+1, c.Field)
		}
		if !builtinOps[c.Op] {
			return fmt.Errorf("条件 #%d 不支持的 op %q", i+1, c.Op)
		}
		if c.Group < 0 || c.Group > MaxConditionGroup {
			return fmt.Errorf("条件 #%d group %d 超出 0..%d", i+1, c.Group, MaxConditionGroup)
		}
		if c.Group > 0 && !ancestor {
			return fmt.Errorf("条件 #%d 非 ancestor.* 字段不能设置 group", i+1)
		}
		if c.Op == "in" {
			if c.Value != "" || len(c.Values) == 0 || len(c.Values) > 32 {
				return fmt.Errorf("条件 #%d in 须使用 1–32 个 values 且不设 value", i+1)
			}
			for _, v := range c.Values {
				if n := utf8.RuneCountInString(v); n == 0 || n > 500 {
					return fmt.Errorf("条件 #%d values 元素须为 1–500 字", i+1)
				}
			}
		} else {
			if len(c.Values) > 0 {
				return fmt.Errorf("条件 #%d op=%s 不能设置 values", i+1, c.Op)
			}
			if n := utf8.RuneCountInString(c.Value); n == 0 || n > 500 {
				return fmt.Errorf("条件 #%d value 须为 1–500 字", i+1)
			}
			if c.Op == "regex" {
				if _, err := regexp.Compile(c.Value); err != nil {
					return fmt.Errorf("条件 #%d 正则无效: %w", i+1, err)
				}
			}
		}
		if c.Op != "not_contains" {
			if c.Field == "process.file.path" {
				hasSelfExe = true
			}
			if c.Field == "process.parent_process.file.path" || (ancestor && target == "file.path") {
				hasLineageExe = true
			}
		}
	}
	if !hasSelfExe || !hasLineageExe {
		return errors.New("内置良性链必须同时约束当前进程可执行路径（process.file.path）与父/祖先可执行路径")
	}
	return nil
}

// NeedsLineageConditions 条件列表是否引用了多跳祖先字段（ancestor.*）
func NeedsLineageConditions(conds []Condition) bool {
	return slices.ContainsFunc(conds, func(c Condition) bool {
		return strings.HasPrefix(c.Field, ancestorPrefix)
	})
}

type compiledCond struct {
	field    string
	ancestor bool
	group    int
	op       string
	want     string
	wants    []string
	words    []string
	re       *regexp.Regexp
}

type compiledSet struct {
	direct   []compiledCond
	anyAnc   []compiledCond
	grouped  [][]compiledCond
	ancestor bool
}

func compileConditions(conds []Condition) compiledSet {
	var out compiledSet
	byGroup := map[int][]compiledCond{}
	var groupOrder []int
	for _, c := range conds {
		sub, anc := strings.CutPrefix(c.Field, ancestorPrefix)
		cc := compiledCond{
			field:    c.Field,
			ancestor: anc,
			group:    c.Group,
			op:       c.Op,
			want:     strings.ToLower(c.Value),
		}
		if anc {
			cc.field = sub
			out.ancestor = true
		}
		if c.Op == "in" {
			cc.wants = make([]string, len(c.Values))
			for i, v := range c.Values {
				cc.wants[i] = strings.ToLower(v)
			}
		} else if c.Op == "regex" {
			cc.re, _ = regexp.Compile(c.Value)
		} else if c.Op == "tokens" {
			cc.words = strings.Fields(cc.want)
		}
		switch {
		case !anc:
			out.direct = append(out.direct, cc)
		case cc.group == 0:
			out.anyAnc = append(out.anyAnc, cc)
		default:
			if _, seen := byGroup[cc.group]; !seen {
				groupOrder = append(groupOrder, cc.group)
			}
			byGroup[cc.group] = append(byGroup[cc.group], cc)
		}
	}
	slices.Sort(groupOrder)
	for _, g := range groupOrder {
		out.grouped = append(out.grouped, byGroup[g])
	}
	return out
}

func (c compiledCond) matchMap(m map[string]any) bool {
	rawVal, ok := Lookup(m, c.field)
	if !ok {
		return false
	}
	if c.op == "regex" {
		return c.re != nil && c.re.MatchString(rawVal)
	}
	v := strings.ToLower(rawVal)
	switch c.op {
	case "equals":
		return v == c.want
	case "contains":
		return strings.Contains(v, c.want)
	case "startswith":
		return strings.HasPrefix(v, c.want)
	case "endswith":
		return strings.HasSuffix(v, c.want)
	case "not_contains":
		return !strings.Contains(v, c.want)
	case "in":
		return slices.Contains(c.wants, v)
	case "tokens":
		// 按字符边界截，截后最多比上限短 3 字节
		limit := cmdLineMax
		if c.parentCmdLine() {
			limit = parentCmdLineMax
		}
		if len(rawVal) >= limit-3 {
			return false
		}
		return tokensMatch(c.words, v)
	default:
		return false
	}
}

func (s compiledSet) matches(raw map[string]any, lineage []map[string]any) bool {
	for _, c := range s.direct {
		if !c.matchMap(raw) {
			return false
		}
	}
	if !s.ancestor {
		return true
	}
	if lineage == nil {
		lineage = DefaultLineage(raw)
	}
	for _, c := range s.anyAnc {
		if !slices.ContainsFunc(lineage, c.matchMap) {
			return false
		}
	}
	for _, grp := range s.grouped {
		matched := slices.ContainsFunc(lineage, func(anc map[string]any) bool {
			for _, c := range grp {
				if !c.matchMap(anc) {
					return false
				}
			}
			return true
		})
		if !matched {
			return false
		}
	}
	return true
}

// DefaultLineage 从事件内嵌的 process.parent_process 提取单跳父进程作为兜底血缘
func DefaultLineage(raw map[string]any) []map[string]any {
	proc, ok := raw["process"].(map[string]any)
	if !ok {
		return nil
	}
	parent, ok := proc["parent_process"].(map[string]any)
	if !ok || len(parent) == 0 {
		return nil
	}
	return []map[string]any{parent}
}

// Matches 事件体是否满足全部条件（仅用事件自身与内嵌 parent_process）；没有条件视为满足
func Matches(conds []Condition, raw map[string]any) bool {
	return MatchesWithLineage(conds, raw, nil)
}

// MatchesWithLineage 事件体与多跳祖先链是否满足全部条件；lineage 为 nil 时退回 DefaultLineage(raw)
func MatchesWithLineage(conds []Condition, raw map[string]any, lineage []map[string]any) bool {
	if len(conds) == 0 {
		return true
	}
	return compileConditions(conds).matches(raw, lineage)
}

// Lookup 按 dot path 取事件体里的标量值；路径不存在或落在对象、数组上返回 false
func Lookup(raw map[string]any, path string) (string, bool) {
	var cur any = raw
	for _, part := range strings.Split(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return "", false
		}
		if cur, ok = m[part]; !ok {
			return "", false
		}
	}
	switch v := cur.(type) {
	case nil, map[string]any, []any:
		return "", false
	case string:
		return v, true
	default:
		return fmt.Sprint(v), true
	}
}
