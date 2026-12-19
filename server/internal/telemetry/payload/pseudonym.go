package payload

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Pseudonymizer 用安装盐给实体生成稳定假名令牌：<kind#16hex>。
// token = <kind#16hex>，hex = HMAC-SHA256(salt, kind + "\x00" + canonical)[:8] 的小写十六进制。
// 同一安装内同实体同令牌；盐不同则跨安装不可关联。
type Pseudonymizer struct {
	salt []byte

	// 已知用户名（小写、按长度降序去重）：自由文本里的裸用户名据此替换为 user 令牌。
	knownUsers   []string
	knownUsersRE *regexp.Regexp
	// 已知主机名（来自资产表）：短主机名（如 web01、WIN-DC01）没有 TLD，FQDN 规则认不出，据此替换为 host 令牌。
	knownHostsRE *regexp.Regexp
}

// NewPseudonymizer 用 32 字节安装盐构造；盐为空时退化为固定开发盐（仅测试）。
func NewPseudonymizer(salt []byte) *Pseudonymizer {
	if len(salt) == 0 {
		salt = []byte("openxdr-telemetry-dev-salt")
	}
	return &Pseudonymizer{salt: salt}
}

// SetKnownUsers 注入已知用户名列表（通常来自库中 users.username / events.username）。
// 仅保留形如普通账号名的项（字母数字开头，允许 ._-），去重、转小写、按长度降序，
// 使自由文本中的裸用户名也能替换成 <user#hex>；长度 <2 的忽略，避免误伤单字母。
func (p *Pseudonymizer) SetKnownUsers(names []string) {
	p.knownUsers, p.knownUsersRE = knownNames(names)
}

// SetKnownHosts 注入已知主机名列表（通常来自 assets.hostname），规则同 SetKnownUsers。
func (p *Pseudonymizer) SetKnownHosts(names []string) {
	_, p.knownHostsRE = knownNames(names)
}

// knownNames 规范化名单（小写、去重、按长度降序，长名优先匹配）并编译整词匹配正则；名单为空返回 nil。
func knownNames(names []string) ([]string, *regexp.Regexp) {
	seen := map[string]bool{}
	out := make([]string, 0, len(names))
	for _, n := range names {
		c := strings.ToLower(strings.TrimSpace(n))
		if len(c) < 2 || len(c) > 128 || seen[c] || !knownUserNameRE.MatchString(c) {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) > len(out[j])
		}
		return out[i] < out[j]
	})
	if len(out) == 0 {
		return out, nil
	}
	quoted := make([]string, len(out))
	for i, u := range out {
		quoted[i] = regexp.QuoteMeta(u)
	}
	return out, regexp.MustCompile(`(?i)\b(?:` + strings.Join(quoted, "|") + `)\b`)
}

// KnownUsers 返回已注入的已知用户名（小写）。
func (p *Pseudonymizer) KnownUsers() []string {
	return append([]string(nil), p.knownUsers...)
}

var knownUserNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_.\-]*$`)

// Token 生成 <kind#hex> 令牌。kind 是实体类别，canonical 是规范化后的值。
func (p *Pseudonymizer) Token(kind, canonical string) string {
	m := hmac.New(sha256.New, p.salt)
	m.Write([]byte(kind))
	m.Write([]byte{0})
	m.Write([]byte(canonical))
	sum := m.Sum(nil)
	return "<" + kind + "#" + hex.EncodeToString(sum[:8]) + ">"
}

// Host 主机名/域名/SNI：去尾点、小写。
func (p *Pseudonymizer) Host(name string) string {
	c := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	if c == "" {
		return ""
	}
	return p.Token("host", c)
}

// User 用户名：去 DOMAIN\ 前缀、小写。
func (p *Pseudonymizer) User(name string) string {
	c := strings.TrimSpace(name)
	if i := strings.LastIndexByte(c, '\\'); i >= 0 {
		c = c[i+1:]
	}
	c = strings.ToLower(c)
	if c == "" {
		return ""
	}
	return p.Token("user", c)
}

// Domain DOMAIN\user 的域部分，小写。
func (p *Pseudonymizer) Domain(name string) string {
	c := strings.TrimSpace(name)
	if i := strings.LastIndexByte(c, '\\'); i > 0 {
		c = c[:i]
	} else {
		c = ""
	}
	c = strings.ToLower(c)
	if c == "" {
		return ""
	}
	return p.Token("domain", c)
}

// IP IP 或 CIDR：Unmap 后规范形式；CIDR 保留前缀长度。
func (p *Pseudonymizer) IP(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "/") {
		pref, err := netip.ParsePrefix(s)
		if err != nil {
			return p.Token("ip", strings.ToLower(s))
		}
		pref = pref.Masked()
		tok := p.Token("ip", pref.Addr().Unmap().String())
		return tok + "/" + itoa(pref.Bits())
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return p.Token("ip", strings.ToLower(s))
	}
	return p.Token("ip", addr.Unmap().String())
}

// Path 绝对路径：统一 /、Clean。
func (p *Pseudonymizer) Path(s string) string {
	c := strings.ReplaceAll(strings.TrimSpace(s), "\\", "/")
	if c == "" {
		return ""
	}
	c = filepath.ToSlash(filepath.Clean(c))
	return p.Token("path", c)
}

// Hash 文件哈希：小写。
func (p *Pseudonymizer) Hash(s string) string {
	c := strings.ToLower(strings.TrimSpace(s))
	if c == "" {
		return ""
	}
	return p.Token("hash", c)
}

// KeyFP SSH 公钥指纹：原样。
func (p *Pseudonymizer) KeyFP(s string) string {
	c := strings.TrimSpace(s)
	if c == "" {
		return ""
	}
	return p.Token("keyfp", c)
}

// Container 容器 ID 或名称：小写。
func (p *Pseudonymizer) Container(s string) string {
	c := strings.ToLower(strings.TrimSpace(s))
	if c == "" {
		return ""
	}
	return p.Token("container", c)
}

// Email 邮箱：小写。
func (p *Pseudonymizer) Email(s string) string {
	c := strings.ToLower(strings.TrimSpace(s))
	if c == "" {
		return ""
	}
	return p.Token("email", c)
}

// SID Windows SID：原样。
func (p *Pseudonymizer) SID(s string) string {
	c := strings.TrimSpace(s)
	if c == "" {
		return ""
	}
	return p.Token("sid", c)
}

// MAC 网卡地址：小写冒号格式。
func (p *Pseudonymizer) MAC(s string) string {
	c := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), "-", ":"))
	if c == "" {
		return ""
	}
	return p.Token("mac", c)
}

// Proc 非白名单进程名：小写 basename。
func (p *Pseudonymizer) Proc(name string) string {
	c := strings.ToLower(strings.TrimSpace(name))
	if i := strings.LastIndexAny(c, `/\`); i >= 0 {
		c = c[i+1:]
	}
	if c == "" {
		return ""
	}
	return p.Token("proc", c)
}

// Argv 命令行整体：空白归一后 HMAC。
func (p *Pseudonymizer) Argv(cmd string) string {
	c := strings.Join(strings.Fields(cmd), " ")
	if c == "" {
		return ""
	}
	return p.Token("argv", c)
}

// CustomRule 自定义规则 ID：原样。
func (p *Pseudonymizer) CustomRule(id string) string {
	id = strings.TrimSpace(id)
	if id == "" {
		return ""
	}
	return p.Token("custom", id)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
