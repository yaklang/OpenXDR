package intel

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"openxdr/server/ent"
	"openxdr/server/internal/cluster"
	"openxdr/server/internal/hostimport"
)

// 自定义订阅：管理员填地址、格式与级别，和内置源一样定时拉取、开关、落库。
// 地址与认证头的值可能带密钥，用 HOST_CREDENTIAL_KEY 加密保存，接口只回显主机名；
// 出站经系统集成的放行清单校验（内网地址须显式放行，元数据与本机地址一律拒绝），不跟随重定向。

const maxCustomFeeds = 20

// ErrCustomFeedNotFound 要删除的自定义源不存在。
var ErrCustomFeedNotFound = errors.New("自定义情报源不存在")

// CustomFormats 自定义源支持的格式。
var CustomFormats = map[string]func(io.Reader) ([]Entry, error){
	"list":      parseAuto,         // 一行一条 IP、域名或哈希
	"hosts":     parseHostsFile,    // hosts 文件，取域名
	"threatfox": parseThreatFoxZIP, // abuse.ch ThreatFox 的 CSV 压缩包导出
}

var headerNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,63}$`)

// CustomFeedInput 新建自定义源的参数。
type CustomFeedInput struct {
	Name        string `json:"name"`
	URL         string `json:"url"`
	Format      string `json:"format"`
	Severity    int16  `json:"severity"`
	HeaderName  string `json:"headerName"`
	HeaderValue string `json:"headerValue"`
}

type customFeed struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Format     string `json:"format"`
	Severity   int16  `json:"severity"`
	Host       string `json:"host"`
	URL        []byte `json:"url"`
	HeaderName string `json:"headerName,omitempty"`
	Header     []byte `json:"header,omitempty"`
}

func (c *customFeed) feed() Feed {
	return Feed{ID: c.ID, Name: c.Name, URL: "https://" + c.Host, Severity: c.Severity, parse: CustomFormats[c.Format], custom: c}
}

func (f *Feeds) customFeeds(ctx context.Context) ([]*customFeed, error) {
	var list []*customFeed
	if err := f.getSetting(ctx, customFeedsKey, &list); err != nil && !ent.IsNotFound(err) {
		return nil, err
	}
	for _, c := range list {
		if c == nil || !strings.HasPrefix(c.ID, "custom-") || CustomFormats[c.Format] == nil || len(c.URL) == 0 {
			return nil, errors.New("自定义情报源配置损坏")
		}
	}
	return list, nil
}

// AddCustom 新建自定义源并开启，返回 ID。
func (f *Feeds) AddCustom(ctx context.Context, in CustomFeedInput) (string, error) {
	host, err := in.validate()
	if err != nil {
		return "", err
	}
	if f.Vault == nil {
		return "", errors.New("未配置 HOST_CREDENTIAL_KEY，不能保存自定义情报源")
	}
	var b [6]byte
	_, _ = rand.Read(b[:])
	c := &customFeed{ID: "custom-" + hex.EncodeToString(b[:]), Name: strings.TrimSpace(in.Name), Format: in.Format,
		Severity: in.Severity, Host: host, HeaderName: in.HeaderName}
	if c.URL, err = f.Vault.Seal(hostimport.Secret{Password: in.URL}, "intel-feed:"+c.ID+":url"); err != nil {
		return "", err
	}
	if in.HeaderName != "" {
		if c.Header, err = f.Vault.Seal(hostimport.Secret{Password: in.HeaderValue}, "intel-feed:"+c.ID+":header"); err != nil {
			return "", err
		}
	}
	return c.ID, cluster.WithLock(ctx, f.DB, feedConfigLock, func() error {
		list, err := f.customFeeds(ctx)
		if err != nil {
			return err
		}
		if len(list) >= maxCustomFeeds {
			return fmt.Errorf("自定义情报源最多 %d 个", maxCustomFeeds)
		}
		_, settings, err := f.Config(ctx)
		if err != nil {
			return err
		}
		if err := f.putSetting(ctx, customFeedsKey, append(list, c)); err != nil {
			return err
		}
		settings.Enabled = append(settings.Enabled, c.ID)
		return f.putSetting(ctx, feedSettingsKey, settings)
	})
}

// RemoveCustom 删除自定义源；它的条目在下次同步时清掉（接口删除后立即同步）。
func (f *Feeds) RemoveCustom(ctx context.Context, id string) error {
	return cluster.WithLock(ctx, f.DB, feedConfigLock, func() error {
		list, err := f.customFeeds(ctx)
		if err != nil {
			return err
		}
		kept := slices.DeleteFunc(slices.Clone(list), func(c *customFeed) bool { return c.ID == id })
		if len(kept) == len(list) {
			return ErrCustomFeedNotFound
		}
		return f.putSetting(ctx, customFeedsKey, kept)
	})
}

func (in CustomFeedInput) validate() (string, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" || utf8.RuneCountInString(name) > 64 || strings.ContainsFunc(name, unicode.IsControl) {
		return "", errors.New("名称必填，最多 64 个字符")
	}
	if CustomFormats[in.Format] == nil {
		return "", errors.New("格式只能是 list、hosts 或 threatfox")
	}
	if in.Severity < 1 || in.Severity > 5 {
		return "", errors.New("级别须在 1–5 之间")
	}
	u, err := url.Parse(in.URL)
	if err != nil || len(in.URL) > 2048 || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return "", errors.New("地址须是 HTTPS URL，不含用户名口令与片段")
	}
	if in.HeaderName == "" {
		if in.HeaderValue != "" {
			return "", errors.New("填了认证头的值就要填名称")
		}
		return u.Host, nil
	}
	if !headerNameRe.MatchString(in.HeaderName) || strings.EqualFold(in.HeaderName, "Host") {
		return "", errors.New("认证头名称无效")
	}
	if in.HeaderValue == "" || len(in.HeaderValue) > 4096 || strings.ContainsAny(in.HeaderValue, "\r\n\x00") {
		return "", errors.New("认证头的值必填，最多 4096 字节，不能换行")
	}
	return u.Host, nil
}

// customRequest 解密地址与认证头，给出走放行清单、不跟随重定向的客户端。错误信息不带地址。
func (f *Feeds) customRequest(ctx context.Context, c *customFeed) (string, string, *http.Client, error) {
	if f.Vault == nil || f.Outbound == nil {
		return "", "", nil, errors.New("未配置 HOST_CREDENTIAL_KEY，自定义情报源无法解密")
	}
	address, err := f.Vault.Open(c.URL, "intel-feed:"+c.ID+":url")
	if err != nil {
		return "", "", nil, errors.New("自定义情报源地址无法解密，可能更换过 HOST_CREDENTIAL_KEY，请删除后重建")
	}
	var header hostimport.Secret
	if c.HeaderName != "" {
		if header, err = f.Vault.Open(c.Header, "intel-feed:"+c.ID+":header"); err != nil {
			return "", "", nil, errors.New("自定义情报源认证头无法解密，可能更换过 HOST_CREDENTIAL_KEY，请删除后重建")
		}
	}
	transport, err := f.Outbound(ctx)
	if err != nil {
		return "", "", nil, errors.New("出站放行清单读取失败")
	}
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return address.Password, header.Password, client, nil
}
