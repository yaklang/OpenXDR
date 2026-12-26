// Package av 接收端点杀毒/规则引擎的扫描结论，不执行扫描，也不信任报文里的来源身份。
package av

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

// Origin 只能由持有接入配置的服务端设置，不能从上报报文取值。
// IntegrationID 是提交结论的集成；Observer 保留其字符串形式（与连接器同一口径）。
// Received 是接入节点确认收到的时刻。
type Origin struct {
	IntegrationID uuid.UUID `json:"integration_id"`
	Observer      string    `json:"observer"`
	GroupID       uuid.UUID `json:"group_id"`
	Received      time.Time `json:"received_at"`
}

// Valid 来源是否完整：集成、组与收到时刻都来自接入凭据
func (o Origin) Valid() bool {
	return o.IntegrationID != uuid.Nil && o.GroupID != uuid.Nil && o.Observer != "" && !o.Received.IsZero()
}

// File 被扫描文件的元数据。哈希统一存小写；TLSH 统一存 70 位小写、不带 T1 前缀。
type File struct {
	Path   string `json:"path,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
	SHA1   string `json:"sha1,omitempty"`
	MD5    string `json:"md5,omitempty"`
	TLSH   string `json:"tlsh,omitempty"`
	Size   int64  `json:"size,omitempty"`
}

// Asset 扫描结论自报的主机线索，仅用于在授权组内匹配资产，不提升为平台身份。
type Asset struct {
	Hostname string `json:"hostname,omitempty"`
	IP       string `json:"ip,omitempty"`
}

// Event 一条扫描结论。Raw 是规范化 JSON，只保留本结构声明的字段。
type Event struct {
	EventID     string          `json:"eventId,omitempty"`
	Timestamp   string          `json:"timestamp"`
	Engine      string          `json:"engine"`
	VerdictName string          `json:"verdict"`
	Signature   string          `json:"signature,omitempty"`
	File        File            `json:"file"`
	Asset       Asset           `json:"asset"`
	Scanner     string          `json:"scanner,omitempty"`
	Detail      string          `json:"detail,omitempty"`
	Time        time.Time       `json:"-"`
	Raw         json.RawMessage `json:"-"`
}

var (
	engineName = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)
	hostnameOK = regexp.MustCompile(`^[A-Za-z0-9._-]{1,253}$`)
)

const (
	maxSignature = 256
	maxPath      = 4096
	maxScanner   = 128
	maxDetail    = 4000
	maxEventID   = 256
)

// Parse 校验一条扫描结论并生成规范化 JSON。未知字段不保留。
func Parse(raw []byte) (Event, error) {
	var e Event
	if len(raw) == 0 {
		return e, fmt.Errorf("扫描结论为空")
	}
	if len(raw) > MaxEventBytes {
		return e, fmt.Errorf("扫描结论超过 256 KiB")
	}
	if err := json.Unmarshal(raw, &e); err != nil {
		return e, fmt.Errorf("扫描结论 JSON 无效")
	}
	ts, err := time.Parse(time.RFC3339Nano, e.Timestamp)
	if err != nil {
		ts, err = time.Parse("2006-01-02T15:04:05.999999999-0700", e.Timestamp)
	}
	if err != nil {
		return e, fmt.Errorf("timestamp 必须为带时区的 RFC3339 时间")
	}
	e.Time = ts.UTC()
	if e.Time.Year() < 1 || e.Time.Year() > 9999 {
		return e, fmt.Errorf("timestamp 超出支持的年份范围")
	}
	e.Timestamp = e.Time.Format(time.RFC3339Nano)

	e.EventID = strings.TrimSpace(e.EventID)
	if len(e.EventID) > maxEventID || strings.ContainsAny(e.EventID, "\x00\n\r") {
		return e, fmt.Errorf("eventId 无效或过长")
	}
	if !engineName.MatchString(e.Engine) {
		return e, fmt.Errorf("engine 只能是小写字母、数字与 _ -，最长 32 个字符")
	}
	switch e.VerdictName {
	case "malicious", "suspicious", "clean":
	default:
		return e, fmt.Errorf("verdict 只能是 malicious / suspicious / clean")
	}
	e.Signature = strings.TrimSpace(e.Signature)
	if utf8.RuneCountInString(e.Signature) > maxSignature || strings.ContainsAny(e.Signature, "\x00") {
		return e, fmt.Errorf("signature 不能超过 256 字或包含 NUL")
	}
	if len(e.File.Path) > maxPath || strings.ContainsAny(e.File.Path, "\x00\n\r") {
		return e, fmt.Errorf("file.path 无效或超过 4096 字节")
	}
	if e.File.SHA256, err = normalizeHex(e.File.SHA256, 64); err != nil {
		return e, fmt.Errorf("file.sha256 必须是 64 位十六进制")
	}
	if e.File.SHA1, err = normalizeHex(e.File.SHA1, 40); err != nil {
		return e, fmt.Errorf("file.sha1 必须是 40 位十六进制")
	}
	if e.File.MD5, err = normalizeHex(e.File.MD5, 32); err != nil {
		return e, fmt.Errorf("file.md5 必须是 32 位十六进制")
	}
	if e.File.TLSH != "" {
		if e.File.TLSH, err = NormalizeTLSH(e.File.TLSH); err != nil {
			return e, fmt.Errorf("file.tlsh 必须是 70 位十六进制（可带 T1 前缀）")
		}
	}
	if e.File.Size < 0 {
		return e, fmt.Errorf("file.size 不能为负数")
	}
	if e.File.Path == "" && e.File.SHA256 == "" {
		return e, fmt.Errorf("file.path 与 file.sha256 至少填一个")
	}
	if e.Asset.IP != "" {
		addr, perr := netip.ParseAddr(e.Asset.IP)
		if perr != nil || addr.Zone() != "" {
			return e, fmt.Errorf("asset.ip 无效")
		}
		e.Asset.IP = addr.Unmap().String()
	}
	if e.Asset.Hostname != "" && !hostnameOK.MatchString(e.Asset.Hostname) {
		return e, fmt.Errorf("asset.hostname 无效或超过 253 字符")
	}
	if utf8.RuneCountInString(e.Scanner) > maxScanner || strings.ContainsAny(e.Scanner, "\x00") {
		return e, fmt.Errorf("scanner 不能超过 128 字或包含 NUL")
	}
	if utf8.RuneCountInString(e.Detail) > maxDetail || strings.ContainsAny(e.Detail, "\x00") {
		return e, fmt.Errorf("detail 不能超过 4000 字或包含 NUL")
	}
	normalized, err := json.Marshal(e)
	if err != nil {
		return e, err
	}
	e.Raw = normalized
	return e, nil
}

// NormalizeTLSH 接受 70 位十六进制或带 T1 前缀的 TLSH，统一为 70 位小写、不带 T1。
func NormalizeTLSH(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if strings.HasPrefix(v, "t1") && len(v) == 72 {
		v = v[2:]
	}
	if len(v) != 70 || !isHex(v) {
		return "", fmt.Errorf("TLSH 必须是 70 位十六进制")
	}
	return v, nil
}

func normalizeHex(raw string, length int) (string, error) {
	if raw == "" {
		return "", nil
	}
	v := strings.ToLower(strings.TrimSpace(raw))
	if len(v) != length || !isHex(v) {
		return "", fmt.Errorf("哈希长度或字符无效")
	}
	return v, nil
}

func isHex(s string) bool {
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Time 已在 Parse 中 UTC 化。

// RuleID 平台告警规则标识：av:<engine>:<小写签名>，签名为空或空白时为 unknown。
// 签名里的冒号保留，保证不同签名不合并。
func (e Event) RuleID() string {
	sig := strings.ToLower(strings.TrimSpace(e.Signature))
	if sig == "" {
		sig = "unknown"
	}
	if r := []rune(sig); len(r) > 128 {
		sig = string(r[:128])
	}
	return "av:" + strings.ToLower(e.Engine) + ":" + sig
}

// Severity 映射平台告警级别：恶意 4、可疑 3、干净 1。
func (e Event) Severity() int16 {
	switch e.VerdictName {
	case "malicious":
		return 4
	case "suspicious":
		return 3
	default:
		return 1
	}
}

func (e Event) Verdict() string { return e.VerdictName }

// AssetKey 归属与分片用的资产键：hostname 优先，其次 ip，再退到哈希或路径。
func (e Event) AssetKey() string {
	switch {
	case e.Asset.Hostname != "":
		return e.Asset.Hostname
	case e.Asset.IP != "":
		return e.Asset.IP
	case e.File.SHA256 != "":
		return e.File.SHA256
	default:
		return e.File.Path
	}
}

// CanonicalID 用于稳定事件 ID：优先 eventId，否则由事件字段拼出确定性标识。
func (e Event) CanonicalID() string {
	if e.EventID != "" {
		return e.EventID
	}
	return strings.Join([]string{
		e.Time.UTC().Format(time.RFC3339Nano),
		e.Engine,
		e.VerdictName,
		e.Signature,
		e.File.SHA256,
		e.File.Path,
		e.Asset.Hostname,
		e.Asset.IP,
	}, "|")
}

// Clean 是否干净结论（只落事件不出告警）。
func (e Event) Clean() bool { return e.VerdictName == "clean" }
