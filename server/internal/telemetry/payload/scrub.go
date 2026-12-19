package payload

import (
	"math"
	"net/netip"
	"regexp"
	"strings"
	"unicode/utf8"
)

// ScrubText 对文本做 22 条有序脱敏，返回清洗后的文本与是否发生了替换。
// 先凭据类（1–11）再实体类（12–22），实体令牌与结构化字段共用同一个 Pseudonymizer，
// 因此同一实体在文本样本与结构化样本里得到同一令牌。
// 顺序说明：URL（含 host/path）先于裸 IP 与 FQDN；user@host 先于 FQDN；UUID/长 hex 先于高熵 token 的判定。
func ScrubText(s string, p *Pseudonymizer) (string, bool) {
	if s == "" {
		return "", false
	}
	if p == nil {
		p = NewPseudonymizer(nil)
	}
	orig := s
	// 原文上限 16 KiB，超出按 UTF-8 安全截断后再清洗
	if len(s) > 16*1024 {
		s = truncateUTF8(s, 16*1024)
	}

	// ---------- 凭据类（1–11） ----------
	// 1. URL userinfo
	s = urlUserinfoRE.ReplaceAllString(s, "${1}${2}:***@")
	s = urlTokenRE.ReplaceAllString(s, "${1}***@")
	// 2. 平台/代码 token 前缀
	s = tokenPrefixRE.ReplaceAllString(s, "${1}***")
	// 3. AWS AKIA
	s = akiaRE.ReplaceAllString(s, "AKIA***")
	// 4. 长选项口令
	s = longOptRE.ReplaceAllString(s, "${1}***")
	// 5. PEM / PGP 私钥块（含截断）
	s = pemRE.ReplaceAllString(s, "[REDACTED]")
	// 6. Authorization / Bearer / Cookie
	s = authHeaderRE.ReplaceAllString(s, "${1}[REDACTED]")
	s = bearerRE.ReplaceAllString(s, "[REDACTED]")
	s = cookieRE.ReplaceAllString(s, "[REDACTED]")
	// 7. 键值口令（含中文）
	s = kvSecretRE.ReplaceAllString(s, "${1}[REDACTED]")
	// 7b. 没有 :=： 分隔的口令（密码是Hunter2、password Hunter2）
	s = replaceLooseSecrets(s)
	// 8. 命令行口令
	s = mysqlPassRE.ReplaceAllString(s, "${1}[REDACTED]")
	s = sshpassRE.ReplaceAllString(s, "${1}[REDACTED]")
	s = curlUserRE.ReplaceAllString(s, "${1}[REDACTED]")
	// 9. crypt 口令哈希
	s = cryptRE.ReplaceAllString(s, "[REDACTED]")
	// 10. JWT
	s = jwtRE.ReplaceAllStringFunc(s, func(m string) string { return p.Token("jwt", m) })
	// 22a. 钥匙指纹先于高熵判定，避免 SHA256: 后的 base64 被当成普通高熵 token
	s = keyFpRE.ReplaceAllStringFunc(s, func(m string) string { return p.KeyFP(m) })
	// 11. 高熵 token（排除纯 hex 长串与 UUID，留给后面的 hash/uuid 规则）
	s = replaceHighEntropy(s, p)

	// ---------- 实体类（12–22） ----------
	// 12. UUID
	s = uuidRE.ReplaceAllStringFunc(s, func(m string) string { return p.Token("uuid", strings.ToLower(m)) })
	// 12b. 中国大陆身份证号、手机号
	s = idCardRE.ReplaceAllStringFunc(s, func(m string) string { return p.Token("idcard", strings.ToUpper(m)) })
	s = phoneRE.ReplaceAllStringFunc(s, func(m string) string { return p.Token("phone", m[len(m)-11:]) })
	// 13. 邮箱
	s = emailRE.ReplaceAllStringFunc(s, func(m string) string { return p.Email(m) })
	// 14. URL（host/path 分别令牌，query 只留参数个数）
	s = replaceURLs(s, p)
	// 17. user@host / sshd: user@pts/0（在 FQDN 前）
	s = sshdUserRE.ReplaceAllStringFunc(s, func(m string) string {
		sub := sshdUserRE.FindStringSubmatch(m)
		if len(sub) < 3 {
			return m
		}
		return "sshd: " + p.User(sub[2]) + "@" + sub[3]
	})
	s = userAtHostRE.ReplaceAllStringFunc(s, func(m string) string {
		i := strings.LastIndexByte(m, '@')
		if i <= 0 {
			return m
		}
		return p.User(m[:i]) + "@" + p.Host(m[i+1:])
	})
	// 18. Windows SID
	s = sidRE.ReplaceAllStringFunc(s, func(m string) string { return p.SID(m) })
	// 15. IP / CIDR
	s = replaceIPs(s, p)
	// 16. FQDN
	s = replaceFQDNs(s, p)
	// 20a. UNC 路径 \\server\share\…（在 DOMAIN\user 前，免得 server\share 被拆成域账号、后半截路径漏掉）
	s = uncRE.ReplaceAllStringFunc(s, func(m string) string {
		sub := uncRE.FindStringSubmatch(m)
		return sub[1] + p.Path(sub[2])
	})
	// 19. DOMAIN\user（排除盘符路径 X:\）
	s = replaceDomainUser(s, p)
	// 21. MAC（在 path 前，避免被当作路径片段）
	s = macRE.ReplaceAllStringFunc(s, func(m string) string { return p.MAC(m) })
	// 20. 绝对路径
	s = replacePaths(s, p)
	// 22b. 已知用户名（库中真实账号名的裸出现）：放在路径/域账号等规则之后，
	// 只处理剩余的自由文本（如 "user alice logged in"）；令牌形如 <kind#hex> 不含普通单词，
	// 不会被命中（十六进制片段短于用户名或不在用户名表中）。
	s = replaceKnownHosts(s, p)
	s = replaceKnownUsers(s, p)
	// 22. 哈希 / 长 hex
	s = replaceHashes(s, p)

	return s, s != orig
}

// ---------- 凭据类正则 ----------

var (
	urlUserinfoRE = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^\s/@:]+):[^\s/@]+@`)
	urlTokenRE    = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^\s/@:]+@`)
	tokenPrefixRE = regexp.MustCompile(`\b(gh[pousr]_|github_pat_|glpat-|xox[abprs]-|oxe_|sk-(?:ant-)?)[A-Za-z0-9_-]{16,}`)
	akiaRE        = regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)
	longOptRE     = regexp.MustCompile(`(?i)(--(?:password|passwd|token|secret|api-?key|access-key)[= ])("[^"]*"|'[^']*'|\S+)`)
	pemRE         = regexp.MustCompile(`(?is)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*`)
	authHeaderRE  = regexp.MustCompile(`(?i)(authorization["']?[ \t]*[:=][ \t]*)(?:"(?:[^"\\\r\n]|\\.)*"|'[^'\r\n]*'|[^\r\n]+)`)
	bearerRE      = regexp.MustCompile(`(?i)(?:bearer|basic)\s+[a-z0-9._\-+/=]{12,}`)
	cookieRE      = regexp.MustCompile(`(?i)(?:set-cookie|cookie)\s*:\s*[^\r\n]{6,}`)
	kvSecretRE    = regexp.MustCompile(`(?i)([a-z0-9_.\-]*(?:password|passwd|passphrase|pass|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credentials?)["']?[ \t]*[:=：][ \t]*|(?:密码|口令|密钥|令牌)[ \t]*[:=：][ \t]*)(?:"(?:[^"\\\r\n]|\\.)*"|'[^'\r\n]*'|[^\s"',;，；]+)`)
	mysqlPassRE   = regexp.MustCompile(`(\bmysql(?:dump|admin|import|check|show)?\b[^\r\n]*?\s-p)(?:'[^'\r\n]*'|"[^"\r\n]*"|[^\s]+)`)
	sshpassRE     = regexp.MustCompile(`(\b(?:sshpass\b[^\r\n]*?\s-p|redis-cli\b[^\r\n]*?\s(?:-a|--pass))[ \t]*)(?:'[^'\r\n]*'|"[^"\r\n]*"|[^\s]+)`)
	curlUserRE    = regexp.MustCompile(`(\s(?:-u|--user)[ \t=]*['"]?[^\s:'"]+:)(?:[^\s'"]+)`)
	cryptRE       = regexp.MustCompile(`\$(?:1|2[abxy]|5|6|7|y|gy)\$[^\s:]{8,}`)
	jwtRE         = regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`)
	uuidRE        = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	emailRE       = regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?)+\b`)
	urlRE         = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^\s/?#"']+)([^\s?#"']*)?(?:\?([^\s#"']*))?`)
	sshdUserRE    = regexp.MustCompile(`(?i)(sshd[:\s]+)([A-Za-z0-9_.\-\\]+)@(pts/\d+|tty\w*|notty)`)
	userAtHostRE  = regexp.MustCompile(`\b[A-Za-z0-9_.\-\\]+@[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?)*\b`)
	sidRE         = regexp.MustCompile(`\bS-1-\d+(?:-\d+)+\b`)
	ipv4RE        = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b`)
	ipv6RE        = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{0,4}:){2,8}[0-9a-f]{0,4}(?:/\d{1,3})?\b`)
	fqdnRE        = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|cn|ru|xyz|top|info|dev|local|internal|lan|corp|cloud|app|co|uk|de|jp|fr|us|edu|gov|mil|arpa|biz|me|tv|cc|site|online|store|tech|ai|sh|intra|intranet|localdomain|home|svc|test|lab|private|priv|int|office|example|invalid|xn--[a-z0-9]+)\b`)
	domainUserRE  = regexp.MustCompile(`\b[A-Za-z0-9_.\-]{2,}\\[A-Za-z0-9_.\-]+`)
	pathRE        = regexp.MustCompile(`(^|[\s"'=:(,\[])(/[A-Za-z0-9._~\-][^\s"'<>|,;]*|[A-Za-z]:\\[^\s"'<>|,;]+)`)
	macRE         = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b`)
	keyFpRE       = regexp.MustCompile(`\bSHA256:[A-Za-z0-9+/=]{20,}\b`)
	longHexRE     = regexp.MustCompile(`(?i)\b[0-9a-f]{32,}\b`)
	hex64RE       = regexp.MustCompile(`(?i)\b[0-9a-f]{64}\b`)
	// uncRE UNC 路径；eventRaw 是整段 JSON 拿来清洗的，反斜杠翻倍（\\\\srv\\share），两种写法都认。
	// 前缀不含冒号，C:\ 盘符路径留给规则 20。
	uncRE    = regexp.MustCompile(`(^|[\s"'=(,\[])((?:\\\\){1,2}[^\s\\"'<>|]+\\[^\s"'<>|,;]*)`)
	idCardRE = regexp.MustCompile(`\b[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]\b`)
	phoneRE  = regexp.MustCompile(`(?:\+?86[- ]?)?\b1[3-9]\d{9}\b`)
	// looseSecretRE 口令词后不带 :=：，用「是/为」或空白接值；空白接值时值须含数字或符号（见 looseSecretValue）
	looseSecretRE = regexp.MustCompile(`(?i)((?:密码|口令|密钥|令牌)(?:是|为)[ \t]*|(?:密码|口令|密钥|令牌)[ \t]+|\b(?:password|passwd|passphrase|pwd)[ \t]+(?:is[ \t]+)?)([^\s"',;，；。]+)`)
)

// replaceLooseSecrets 替换没有分隔符的口令值。「密码是/为」后一律替换；只隔空白时（password for root、密码 错误）
// 要求值含数字或符号才替换，免得把普通日志词当口令删掉。
func replaceLooseSecrets(s string) string {
	return looseSecretRE.ReplaceAllStringFunc(s, func(m string) string {
		sub := looseSecretRE.FindStringSubmatch(m)
		if !looseSecretValue(sub[1], sub[2]) {
			return m
		}
		return sub[1] + "[REDACTED]"
	})
}

// looseSecretValue 判断 looseSecretRE 匹配到的值是否当口令处理。
func looseSecretValue(prefix, v string) bool {
	if v == "[REDACTED]" || v == "***" || strings.HasPrefix(v, "<") {
		return false
	}
	if strings.ContainsAny(prefix, "是为") {
		return true
	}
	return strings.ContainsAny(v, "0123456789!@#$%^&*_+=?~")
}

var highEntropyRE = regexp.MustCompile(`[A-Za-z0-9+/_=\-]{24,}`)

// 高熵 token 的字符类别判定：至少两类（大写/小写/数字/符号）
func charClasses(s string) int {
	var upper, lower, digit, sym bool
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= '0' && r <= '9':
			digit = true
		default:
			sym = true
		}
	}
	n := 0
	for _, b := range []bool{upper, lower, digit, sym} {
		if b {
			n++
		}
	}
	return n
}

// ShannonEntropy 计算字符串的香农熵（bit/char）。
func ShannonEntropy(s string) float64 {
	if s == "" {
		return 0
	}
	freq := map[byte]int{}
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	var h float64
	n := float64(len(s))
	for _, c := range freq {
		p := float64(c) / n
		h -= p * log2(p)
	}
	return h
}

func log2(x float64) float64 { return math.Log2(x) }

var isHexStr = regexp.MustCompile(`^[0-9a-fA-F]+$`)

// replaceKnownHosts 把自由文本里出现的已知主机名（来自资产表）替换为 <host#hex>；
// 先于已知用户名执行，免得 zachary-dev 里的 zachary 先被当成用户名拆开。
func replaceKnownHosts(s string, p *Pseudonymizer) string {
	if p == nil || p.knownHostsRE == nil {
		return s
	}
	return p.knownHostsRE.ReplaceAllStringFunc(s, func(m string) string {
		return p.Host(m)
	})
}

// replaceKnownUsers 把自由文本里出现的已知用户名（来自库中真实账号）替换为 <user#hex>。
// 只替换完整单词（\b 边界），大小写不敏感；已令牌化的 <kind#hex> 不含普通单词片段，
// 且正则只匹配整词，因此不会误伤。未注入已知用户名时原样返回。
func replaceKnownUsers(s string, p *Pseudonymizer) string {
	if p == nil || p.knownUsersRE == nil {
		return s
	}
	return p.knownUsersRE.ReplaceAllStringFunc(s, func(m string) string {
		return p.User(m)
	})
}

// replaceHighEntropy 把长度 ≥24、熵 ≥3.5、至少两类的 token 替换为 <token#hex>；
// 纯 hex 长串（≥32，交给 hash 规则）与 UUID 跳过；绝对路径（以 / 开头或 X:\）也跳过，
// 留给规则 20 得到 <path#hex>，与结构化样本里同路径令牌一致。
func replaceHighEntropy(s string, p *Pseudonymizer) string {
	return highEntropyRE.ReplaceAllStringFunc(s, func(m string) string {
		if len(m) < 24 {
			return m
		}
		// 绝对路径（/ 开头）交给规则 20，得到与结构化样本一致的 <path#hex>
		if strings.HasPrefix(m, "/") {
			return m
		}
		if len(m) >= 32 && isHexStr.MatchString(m) {
			return m
		}
		if uuidRE.MatchString(m) {
			return m
		}
		if charClasses(m) < 2 {
			return m
		}
		if ShannonEntropy(m) < 3.5 {
			return m
		}
		return p.Token("token", m)
	})
}

// replaceURLs 把 URL 的 host 与 path 分别令牌化，query 只保留参数个数。
func replaceURLs(s string, p *Pseudonymizer) string {
	return urlRE.ReplaceAllStringFunc(s, func(m string) string {
		sub := urlRE.FindStringSubmatch(m)
		if len(sub) < 4 {
			return m
		}
		scheme, host, path, query := sub[1], sub[2], sub[3], ""
		if len(sub) >= 5 {
			query = sub[4]
		}
		// 若 host 已被前面的规则令牌化（例如 user:***@ 未命中时），仍按原样取 host 部分
		out := scheme
		if host != "" {
			if strings.Contains(host, "@") {
				// userinfo 已由规则 1 处理，仅令牌化 @ 后 host
				i := strings.LastIndexByte(host, '@')
				out += host[:i+1] + p.Host(host[i+1:])
			} else {
				out += p.Host(host)
			}
		}
		if path != "" && path != "/" {
			out += "/" + p.Path(path)
		} else if path == "/" {
			out += "/"
		}
		if query != "" {
			n := strings.Count(query, "&") + 1
			out += "?n=" + itoa(n)
		}
		return out
	})
}

// replaceIPs 替换合法 IPv4/IPv6（含 CIDR），跳过 v 前缀版本号与五段式版本号。
func replaceIPs(s string, p *Pseudonymizer) string {
	// IPv4
	s = replaceMatches(s, ipv4RE, func(m string, start, end int) (string, bool) {
		// v1.2.3.4 / 1.2.3.4.5 视为版本号
		if isVersionIPv4(s, start, end) {
			return m, false
		}
		if end < len(s) && s[end] == '.' {
			return m, false
		}
		addrPart, prefix := m, ""
		if i := strings.IndexByte(m, '/'); i >= 0 {
			addrPart, prefix = m[:i], m[i:]
		}
		addr, err := netip.ParseAddr(addrPart)
		if err != nil || !addr.Is4() {
			return m, false
		}
		tok := p.Token("ip", addr.Unmap().String())
		if prefix != "" {
			tok += prefix
		}
		return tok, true
	})
	// IPv6
	s = replaceMatches(s, ipv6RE, func(m string, start, end int) (string, bool) {
		addrPart, prefix := m, ""
		if i := strings.IndexByte(m, '/'); i >= 0 {
			addrPart, prefix = m[:i], m[i:]
		}
		addr, err := netip.ParseAddr(addrPart)
		if err != nil || !addr.Is6() {
			return m, false
		}
		tok := p.Token("ip", addr.Unmap().String())
		if prefix != "" {
			tok += prefix
		}
		return tok, true
	})
	return s
}

// isVersionIPv4 判断匹配位置是否为版本号写法（v 前缀或紧邻的 version 字样）。
func isVersionIPv4(s string, start, end int) bool {
	if start > 0 && (s[start-1] == 'v' || s[start-1] == 'V') {
		return true
	}
	pre := strings.ToLower(s[:start])
	return strings.HasSuffix(pre, "version ") || strings.HasSuffix(pre, "version:")
}

// replaceMatches 用位置回调做替换，回调返回 (替换文本, 是否替换)。
func replaceMatches(s string, re *regexp.Regexp, fn func(m string, start, end int) (string, bool)) string {
	locs := re.FindAllStringIndex(s, -1)
	if len(locs) == 0 {
		return s
	}
	var b strings.Builder
	last := 0
	for _, loc := range locs {
		m := s[loc[0]:loc[1]]
		rep, ok := fn(m, loc[0], loc[1])
		if !ok {
			continue
		}
		b.WriteString(s[last:loc[0]])
		b.WriteString(rep)
		last = loc[1]
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// replaceFQDNs 替换公开后缀表内的 FQDN（<host#hex>.<tld>）。
func replaceFQDNs(s string, p *Pseudonymizer) string {
	return fqdnRE.ReplaceAllStringFunc(s, func(m string) string {
		lower := strings.ToLower(m)
		idx := strings.LastIndexByte(lower, '.')
		if idx <= 0 {
			return m
		}
		host, tld := lower[:idx], lower[idx+1:]
		return p.Token("host", host) + "." + tld
	})
}

// replaceDomainUser 替换 DOMAIN\user（排除 X:\ 盘符与已令牌化内容）。
func replaceDomainUser(s string, p *Pseudonymizer) string {
	return replaceMatches(s, domainUserRE, func(m string, start, end int) (string, bool) {
		// 排除盘符 C:\path（反斜杠后紧跟单个字符且前面是单字母）
		i := strings.IndexByte(m, '\\')
		if i < 0 {
			return m, false
		}
		dom, user := m[:i], m[i+1:]
		if len(dom) == 1 && end < len(s) && len(user) > 0 {
			// 形如 C:\Windows 由 path 规则处理
			return m, false
		}
		// 已令牌化内容含 # 与 <>，不会被本正则匹配；排除含 # 的
		if strings.ContainsAny(m, "#<>") {
			return m, false
		}
		return p.Token("domain", strings.ToLower(dom)) + "\\" + p.Token("user", strings.ToLower(user)), true
	})
}

// replacePaths 替换绝对路径；跳过已令牌化的 URL 片段（前一个字符为 / 或 : 的情况）。
func replacePaths(s string, p *Pseudonymizer) string {
	return replaceMatches(s, pathRE, func(m string, start, end int) (string, bool) {
		sub := pathRE.FindStringSubmatch(m)
		if len(sub) < 3 {
			return m, false
		}
		prefix, path := sub[1], sub[2]
		// 处理前缀：match 包含前缀字符，替换时保留
		_ = prefix
		pathStart := start + len(prefix)
		if pathStart > 0 && (s[pathStart-1] == '/' || s[pathStart-1] == ':') {
			return m, false
		}
		if strings.ContainsAny(path, "#<>") {
			return m, false
		}
		// 纯 "/" 或 "/-" 之类太短的不替换
		if len(path) < 2 {
			return m, false
		}
		return prefix + p.Path(path), true
	})
}

// replaceHashes 替换 64 位 hex（<hash#hex>）与 32+ hex（<hash#hex>）。
func replaceHashes(s string, p *Pseudonymizer) string {
	s = hex64RE.ReplaceAllStringFunc(s, func(m string) string { return p.Hash(m) })
	return longHexRE.ReplaceAllStringFunc(s, func(m string) string { return p.Hash(m) })
}

// truncateUTF8 按字节上限做 UTF-8 安全截断（不截断半个字符）。
func truncateUTF8(s string, max int) string {
	if len(s) <= max {
		return s
	}
	s = s[:max]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}
