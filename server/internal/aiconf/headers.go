package aiconf

import (
	"errors"
	"fmt"
	"strings"

	"openxdr/server/internal/hostimport"
	"openxdr/server/internal/modelroute"
)

const (
	// MaxHeaders 每套推理服务最多允许的自定义请求头数量。
	MaxHeaders = 16
	// MaxHeaderNameLen 请求头名称最大长度（RFC 7230 token）。
	MaxHeaderNameLen = 64
	// MaxHeaderValueLen 单个请求头值最大长度（ASCII 可打印字符）。
	MaxHeaderValueLen = 1024
)

// HeaderSet 固定长度数组，与 Providers 一样保证 Config/Provider 可按值复制且可直接比较。
type HeaderSet [MaxHeaders]modelroute.Header

// List 按保存顺序返回非空请求头；空列表返回空切片而不是 nil。
func (h HeaderSet) List() []modelroute.Header {
	out := make([]modelroute.Header, 0, MaxHeaders)
	for _, v := range h {
		if v.Name != "" {
			out = append(out, v)
		}
	}
	return out
}

func headerSetOf(in []modelroute.Header) HeaderSet {
	var out HeaderSet
	n := 0
	for _, h := range in {
		if h.Name == "" || n >= MaxHeaders {
			continue
		}
		out[n] = h
		n++
	}
	return out
}

type headerStored struct {
	Name  string  `json:"name"`
	Value *secret `json:"value,omitempty"`
}

// HeaderPatch 单个请求头修改。Value 为 nil 表示沿用同名的已保存值；整份列表替换当前请求头集合。
type HeaderPatch struct {
	Name  string  `json:"name"`
	Value *string `json:"value,omitempty"`
}

// HeaderView 请求头脱敏视图：只给名称与末四位，不回显值。
type HeaderView struct {
	Name string `json:"name"`
	Hint string `json:"hint,omitempty"`
}

// reservedHeaders 与 Solaris SDK endpoint.headers 的保留规则对齐，并加上平台自身管理的标记头。
// 鉴权、内容类型、Host 与连接控制头由协议层生成，不允许自定义覆盖。
var reservedHeaders = map[string]bool{
	"authorization": true, "content-type": true, "accept": true, "host": true,
	"content-length": true, "transfer-encoding": true, "connection": true,
	"proxy-connection": true, "proxy-authorization": true, "keep-alive": true,
	"te": true, "trailer": true, "upgrade": true, "expect": true,
	"x-api-key": true, "x-opencode-session": true, "x-opencode-client": true,
}

func validHeaderName(name string) bool {
	if len(name) == 0 || len(name) > MaxHeaderNameLen {
		return false
	}
	for i := range len(name) {
		b := name[i]
		if (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') {
			continue
		}
		switch b {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		default:
			return false
		}
	}
	return true
}

func validHeaderValue(value string) bool {
	if len(value) > MaxHeaderValueLen {
		return false
	}
	if len(value) == 0 {
		return true
	}
	if value[0] == ' ' || value[len(value)-1] == ' ' {
		return false
	}
	for i := range len(value) {
		b := value[i]
		if b < 0x20 || b > 0x7e {
			return false
		}
	}
	return true
}

func checkHeaderPatches(in []HeaderPatch) error {
	if len(in) > MaxHeaders {
		return fmt.Errorf("自定义请求头最多 %d 个", MaxHeaders)
	}
	seen := map[string]bool{}
	for _, h := range in {
		if !validHeaderName(h.Name) {
			return fmt.Errorf("请求头名称 %q 不合法：仅支持 1–%d 个 ASCII token 字符，不能含空格、冒号或换行", h.Name, MaxHeaderNameLen)
		}
		lower := strings.ToLower(h.Name)
		if reservedHeaders[lower] {
			return fmt.Errorf("请求头 %s 由平台或协议管理，不能自定义", h.Name)
		}
		if seen[lower] {
			return fmt.Errorf("请求头 %s 重复（名称不区分大小写）", h.Name)
		}
		seen[lower] = true
		if h.Value != nil && !validHeaderValue(*h.Value) {
			return fmt.Errorf("请求头 %s 的值不合法：须为不超过 %d 个可打印 ASCII 字符且首尾不能有空格（可为空）", h.Name, MaxHeaderValueLen)
		}
	}
	return nil
}

func mainHeaderBinding(name string) string {
	return "setting:ai:header:" + strings.ToLower(name)
}

func providerHeaderBinding(id, name string) string {
	return "setting:ai:provider:" + id + ":header:" + strings.ToLower(name)
}

// openHeaders 解密保存的请求头。任何一项无效或解不开都整体拒绝（ok=false），不发送残缺请求头。
func (s *Store) openHeaders(raw []headerStored, binding func(string) string) (HeaderSet, bool) {
	var out HeaderSet
	if len(raw) > MaxHeaders {
		return out, false
	}
	seen := map[string]bool{}
	list := make([]modelroute.Header, 0, len(raw))
	for _, h := range raw {
		lower := strings.ToLower(h.Name)
		if !validHeaderName(h.Name) || reservedHeaders[lower] || seen[lower] || h.Value == nil || len(h.Value.Sealed) == 0 {
			return HeaderSet{}, false
		}
		seen[lower] = true
		plain, err := s.Vault.Open(h.Value.Sealed, binding(h.Name))
		if err != nil || !validHeaderValue(plain.Password) {
			return HeaderSet{}, false
		}
		list = append(list, modelroute.Header{Name: h.Name, Value: plain.Password})
	}
	return headerSetOf(list), true
}

// resolveHeaderPatches 把请求头修改合并到已有明文列表，供 Preview 使用。
func resolveHeaderPatches(in []HeaderPatch, existing []modelroute.Header) ([]modelroute.Header, error) {
	if err := checkHeaderPatches(in); err != nil {
		return nil, err
	}
	old := make(map[string]string, len(existing))
	for _, h := range existing {
		old[strings.ToLower(h.Name)] = h.Value
	}
	out := make([]modelroute.Header, 0, len(in))
	for _, p := range in {
		if p.Value != nil {
			out = append(out, modelroute.Header{Name: p.Name, Value: *p.Value})
			continue
		}
		v, ok := old[strings.ToLower(p.Name)]
		if !ok {
			return nil, fmt.Errorf("%w：请求头 %s 没有已保存的值，请填写值", ErrInvalidConfig, p.Name)
		}
		out = append(out, modelroute.Header{Name: p.Name, Value: v})
	}
	return out, nil
}

// saveHeaders 把请求头修改加密落库：新值用 Vault 加密，未填值的同名项沿用旧密文。
func (s *Store) saveHeaders(old []headerStored, in []HeaderPatch, binding func(string) string) ([]headerStored, error) {
	if err := checkHeaderPatches(in); err != nil {
		return nil, err
	}
	oldByLower := make(map[string]headerStored, len(old))
	for _, h := range old {
		if h.Name != "" {
			oldByLower[strings.ToLower(h.Name)] = h
		}
	}
	out := make([]headerStored, 0, len(in))
	for _, p := range in {
		if p.Value != nil {
			if s.Vault == nil {
				return nil, ErrNoVault
			}
			sealed, err := s.Vault.Seal(hostimport.Secret{Password: *p.Value}, binding(p.Name))
			if err != nil {
				return nil, err
			}
			out = append(out, headerStored{Name: p.Name, Value: &secret{Sealed: sealed, Hint: tail(*p.Value)}})
			continue
		}
		prev, ok := oldByLower[strings.ToLower(p.Name)]
		if !ok || prev.Value == nil || len(prev.Value.Sealed) == 0 {
			return nil, fmt.Errorf("%w：请求头 %s 没有已保存的值，请填写值", ErrInvalidConfig, p.Name)
		}
		if _, err := s.Vault.Open(prev.Value.Sealed, binding(p.Name)); err != nil {
			return nil, fmt.Errorf("%w：请求头 %s 已保存的值无法解密，请重新填写", ErrInvalidConfig, p.Name)
		}
		out = append(out, headerStored{Name: p.Name, Value: prev.Value})
	}
	return out, nil
}

func headersAllExplicit(in []HeaderPatch) bool {
	for _, h := range in {
		if h.Value == nil {
			return false
		}
	}
	return true
}

// checkHeaderReuse 请求头值按凭据管理：换了服务地址就不能把已保存的请求头带到新地址。
func checkHeaderReuse(before, after Config, p Patch) error {
	beforeBase := strings.TrimRight(before.BaseURL, "/")
	afterBase := strings.TrimRight(after.BaseURL, "/")
	if beforeBase != afterBase && len(before.Headers.List()) > 0 && len(after.Headers.List()) > 0 {
		if p.Headers == nil || !headersAllExplicit(*p.Headers) {
			return ErrHeaderReuse
		}
	}
	if p.Providers == nil {
		return nil
	}
	old := map[string]Provider{}
	for _, v := range before.Providers {
		if v.ID != "" {
			old[v.ID] = v
		}
	}
	for _, next := range *p.Providers {
		prev, ok := old[next.ID]
		if !ok || strings.TrimRight(next.BaseURL, "/") == strings.TrimRight(prev.BaseURL, "/") {
			continue
		}
		if len(prev.Headers.List()) == 0 {
			continue
		}
		if next.Headers == nil || !headersAllExplicit(*next.Headers) {
			return ErrHeaderReuse
		}
	}
	return nil
}

func headerViews(h HeaderSet) []HeaderView {
	list := h.List()
	out := make([]HeaderView, 0, len(list))
	for _, v := range list {
		out = append(out, HeaderView{Name: v.Name, Hint: tail(v.Value)})
	}
	return out
}

// ErrHeaderReuse 控制台保存的请求头值只属于保存时的服务地址；拒绝而不是静默丢掉或转发到新地址。
var ErrHeaderReuse = errors.New("更换服务地址时须重新填写或移除已保存的请求头")
