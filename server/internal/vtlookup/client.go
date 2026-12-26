// Package vtlookup 查询 VirusTotal 文件报告；不自动写入 IOC，结果只作研判参考。
package vtlookup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

var (
	ErrDisabled = errors.New("尚未配置 VirusTotal API Key")
	ErrQuota    = errors.New("VirusTotal 查询达到本地额度上限，请稍后重试")
	ErrAuth     = errors.New("VirusTotal 拒绝了 API Key")
)

// DefaultBaseURL VirusTotal 官方 API 根地址。
const DefaultBaseURL = "https://www.virustotal.com"

// Stats 引擎判定统计。
type Stats struct {
	Malicious  int `json:"malicious"`
	Suspicious int `json:"suspicious"`
	Undetected int `json:"undetected"`
	Harmless   int `json:"harmless"`
}

// EngineHit 单个判恶意/可疑的引擎结论。
type EngineHit struct {
	Engine  string `json:"engine"`
	Verdict string `json:"verdict"`
	Result  string `json:"result"`
}

// Result 一次文件查询结果（缓存后原样返回，Cached 标是否命中本地缓存）。
type Result struct {
	Provider  string      `json:"provider"`
	Hash      string      `json:"hash"`
	Found     bool        `json:"found"`
	QueriedAt time.Time   `json:"queriedAt"`
	ExpiresAt time.Time   `json:"expiresAt"`
	Cached    bool        `json:"cached"`
	Stats     Stats       `json:"stats"`
	Name      string      `json:"name,omitempty"`
	Type      string      `json:"type,omitempty"`
	Size      int64       `json:"size,omitempty"`
	TLSH      string      `json:"tlsh,omitempty"`
	Engines   []EngineHit `json:"engines"`
}

// NormalizeHash 校验并小写归一 MD5 / SHA-1 / SHA-256。
func NormalizeHash(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch len(v) {
	case 32, 40, 64:
	default:
		return "", errors.New("需要有效的 MD5/SHA-1/SHA-256 哈希")
	}
	for _, c := range v {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return "", errors.New("需要有效的 MD5/SHA-1/SHA-256 哈希")
		}
	}
	return v, nil
}

// Query 调用 VirusTotal 文件接口，不跟随重定向（避免把密钥带去别的域名）。
func Query(ctx context.Context, client *http.Client, baseURL, key, hash string) (Result, error) {
	result := Result{Provider: "virustotal", Hash: hash, Engines: []EngineHit{}}
	if key == "" {
		return result, ErrDisabled
	}
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(baseURL, "/")+"/api/v3/files/"+hash, nil)
	if err != nil {
		return result, errors.New("无法构造 VirusTotal 请求")
	}
	request.Header.Set("x-apikey", key)
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	copyClient := *client
	copyClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := copyClient.Do(request)
	if err != nil {
		return result, errors.New("连接 VirusTotal 失败，请检查网络与代理配置")
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		result.QueriedAt = time.Now().UTC()
		result.ExpiresAt = result.QueriedAt.Add(48 * time.Hour)
		return result, nil
	case http.StatusTooManyRequests:
		return result, ErrQuota
	case http.StatusUnauthorized, http.StatusForbidden:
		return result, ErrAuth
	default:
		return result, fmt.Errorf("VirusTotal 返回 HTTP %d", response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, (256<<10)+1))
	if err != nil || len(data) > maxResponseBytes {
		return result, errors.New("VirusTotal 响应读取失败或超过 256 KiB")
	}
	var body struct {
		Data struct {
			Attributes struct {
				LastAnalysisStats struct {
					Malicious  int `json:"malicious"`
					Suspicious int `json:"suspicious"`
					Undetected int `json:"undetected"`
					Harmless   int `json:"harmless"`
				} `json:"last_analysis_stats"`
				MeaningfulName      string `json:"meaningful_name"`
				TypeDescription     string `json:"type_description"`
				Size                int64  `json:"size"`
				TLSH                string `json:"tlsh"`
				FirstSubmissionAt   int64  `json:"first_submission_date"`
				LastAnalysisResults map[string]struct {
					EngineName string `json:"engine_name"`
					Result     string `json:"result"`
					Category   string `json:"category"`
				} `json:"last_analysis_results"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if json.Unmarshal(data, &body) != nil {
		return result, errors.New("VirusTotal 返回无效响应")
	}
	attr := body.Data.Attributes
	result.Found = true
	result.Stats = Stats{
		Malicious: attr.LastAnalysisStats.Malicious, Suspicious: attr.LastAnalysisStats.Suspicious,
		Undetected: attr.LastAnalysisStats.Undetected, Harmless: attr.LastAnalysisStats.Harmless,
	}
	result.Name = attr.MeaningfulName
	result.Type = attr.TypeDescription
	result.Size = attr.Size
	if t, err := normalizeTLSH(attr.TLSH); err == nil {
		result.TLSH = t
	}
	for _, hit := range attr.LastAnalysisResults {
		if hit.Category != "malicious" && hit.Category != "suspicious" {
			continue
		}
		name := hit.EngineName
		if name == "" {
			name = "unknown"
		}
		result.Engines = append(result.Engines, EngineHit{Engine: name, Verdict: hit.Category, Result: hit.Result})
	}
	sort.SliceStable(result.Engines, func(i, j int) bool {
		if result.Engines[i].Engine != result.Engines[j].Engine {
			return result.Engines[i].Engine < result.Engines[j].Engine
		}
		if result.Engines[i].Verdict != result.Engines[j].Verdict {
			return result.Engines[i].Verdict == "malicious"
		}
		return result.Engines[i].Result < result.Engines[j].Result
	})
	if len(result.Engines) > 10 {
		result.Engines = result.Engines[:10]
	}
	result.QueriedAt = time.Now().UTC()
	result.ExpiresAt = result.QueriedAt.Add(48 * time.Hour)
	return result, nil
}

const maxResponseBytes = 256 << 10

// CacheTTL 文件报告缓存有效期（2 天）。
const CacheTTL = 48 * time.Hour

func normalizeTLSH(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if strings.HasPrefix(v, "t1") && len(v) == 72 {
		v = v[2:]
	}
	if len(v) != 70 {
		return "", errors.New("TLSH 长度无效")
	}
	for _, c := range v {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return "", errors.New("TLSH 字符无效")
		}
	}
	return v, nil
}
