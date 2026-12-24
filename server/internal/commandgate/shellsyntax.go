package commandgate

import (
	"regexp"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// leadKeywords 段首可以有、后面才是命令的 shell 关键字
var leadKeywords = []string{"!", "if", "then", "else", "elif", "do", "while", "until", "time"}

var digits = regexp.MustCompile(`^[0-9]+$`)

// syntaxAgrees 用完整的 shell 语法解析器核对 split：切出来的每个词位置一致，语法都在认得的范围里，
// 命令替换都已递归判过（subs）。引号嵌套、注释、续行这类切分上的分歧，会让判定看到的命令和真正执行的不是一回事，对不上就不放行
func syntaxAgrees(cmd string, segments []segment, subs map[string]bool) bool {
	// $ 与后面的括号被续行隔开时 shell 照样当展开处理，解析器和 split 都只当成普通字符
	if strings.Contains(cmd, "$\\\n") {
		return false
	}
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err != nil {
		return false
	}
	ok := true
	var words []int
	add := func(n syntax.Node) { words = append(words, int(n.Pos().Offset())) }
	syntax.Walk(file, func(n syntax.Node) bool {
		if n == nil || !ok {
			return ok
		}
		switch n := n.(type) {
		case *syntax.File, *syntax.Comment, *syntax.Word, *syntax.Lit, *syntax.BinaryCmd, *syntax.IfClause, *syntax.WhileClause, *syntax.TimeClause:
		case *syntax.UnaryArithm: // 只会出现在 plainParam 认过的截取位置里，算术展开本身不认
		case *syntax.Stmt:
			ok = !n.Background && !n.Coprocess && !n.Disown && !wordsAfterRdrAll(n)
		case *syntax.SglQuoted:
			ok = !n.Dollar
		case *syntax.DblQuoted:
			ok = !n.Dollar
		case *syntax.ForClause:
			ok = !n.Select
		case *syntax.WordIter:
			for _, w := range n.Items {
				add(w)
			}
		case *syntax.CallExpr:
			for _, a := range n.Assigns {
				add(a)
			}
			for _, w := range n.Args {
				add(w)
			}
		case *syntax.Assign:
			ok = n.Index == nil && n.Array == nil
		case *syntax.Redirect:
			ok = plainRedirect(n)
		case *syntax.ParamExp:
			ok = plainParam(n)
		case *syntax.CmdSubst:
			ok = !n.Backquotes && !n.TempFile && !n.ReplyVar && subs[cmd[n.Left.Offset()+2:n.Right.Offset()]]
			return false
		default:
			ok = false
		}
		return ok
	})
	var split []int
	for _, seg := range segments {
		split = append(split, seg.commandOffsets()...)
	}
	return ok && slices.Equal(words, split)
}

// commandOffsets 段里属于命令、赋值与 for 列表的词的位置，不含关键字和 for 变量
func (s segment) commandOffsets() []int {
	i := 0
	for i < len(s.words) && slices.Contains(leadKeywords, s.words[i]) {
		i++
	}
	if i < len(s.words) {
		switch s.words[i] {
		case "done", "fi":
			return nil
		case "for":
			i = min(i+3, len(s.words))
		}
	}
	var out []int
	for _, m := range s.wordMetas[i:] {
		out = append(out, m.pos)
	}
	return out
}

// wordsAfterRdrAll &> 后面还有命令的词。dash 不认 &>，把 & 当后台运行，后面的词就成了另一条命令
func wordsAfterRdrAll(s *syntax.Stmt) bool {
	return slices.ContainsFunc(s.Redirs, func(r *syntax.Redirect) bool {
		return (r.Op == syntax.RdrAll || r.Op == syntax.AppAll) && (s.Cmd == nil || s.Cmd.End().Offset() > r.OpPos.Offset())
	})
}

// plainRedirect 只认读文件、丢弃输出与合并描述符
func plainRedirect(r *syntax.Redirect) bool {
	if r.N != nil && !digits.MatchString(r.N.Value) {
		return false
	}
	switch r.Op {
	case syntax.RdrIn:
		return true
	case syntax.RdrOut, syntax.AppOut, syntax.RdrAll, syntax.AppAll:
		return r.Word.Lit() == "/dev/null"
	case syntax.DplOut:
		return digits.MatchString(r.Word.Lit())
	}
	return false
}

// plainParam 只认取值当文本用的 ${...}：取长度、给默认值、去头尾、替换、改大小写，以及下标与截取位置是数字的。
// 其余形态在 sh 是 bash 时会把变量的取值再展开一次；顺带赋值的按单独一句的赋值看变量名
func plainParam(p *syntax.ParamExp) bool {
	if p.Param == nil || p.NestedParam != nil || p.Flags != nil || p.Excl || p.Width || p.IsSet || p.Names != 0 || len(p.Modifiers) > 0 {
		return false
	}
	if p.Index != nil && !plainIndex(p.Index) || p.Slice != nil && !(plainNumber(p.Slice.Offset) && (p.Slice.Length == nil || plainNumber(p.Slice.Length))) {
		return false
	}
	if p.Exp == nil {
		return true
	}
	switch p.Exp.Op {
	case syntax.OtherParamOps:
		return false
	case syntax.AssignUnset, syntax.AssignUnsetOrNull:
		return p.Index == nil && !riskyName(p.Param.Value)
	}
	return true
}

func plainIndex(x syntax.ArithmExpr) bool {
	w, ok := x.(*syntax.Word)
	return ok && (w.Lit() == "@" || w.Lit() == "*" || digits.MatchString(w.Lit()))
}

func plainNumber(x syntax.ArithmExpr) bool {
	if u, ok := x.(*syntax.UnaryArithm); ok && u.Op == syntax.Minus {
		x = u.X
	}
	w, ok := x.(*syntax.Word)
	return ok && digits.MatchString(w.Lit())
}
