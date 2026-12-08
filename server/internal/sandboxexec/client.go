// Package sandboxexec 调用反转后的离线 sandboxd（POST /exec）执行按需隔离命令。
// 容器全程 --network=none、零模型或平台凭据，仅作为 Solaris 宿主的延迟加载只读计算/解析沙箱工具使用。
package sandboxexec

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// Request 发往 sandboxd POST /exec 的离线执行请求。
type Request struct {
	Cmd            string            `json:"cmd"`
	TimeoutSeconds int               `json:"timeout_seconds,omitempty"`
	Stdin          string            `json:"stdin,omitempty"`
	Files          map[string]string `json:"files,omitempty"`
}

// Result sandboxd POST /exec 的有界结构化回执。
type Result struct {
	ExitCode   int    `json:"exit_code"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	Truncated  bool   `json:"truncated"`
	DurationMS int64  `json:"duration_ms"`
}

// Client 调用远端 sandboxd POST /exec 的 HTTP 客户端。
type Client struct {
	URL  string
	Key  string
	HTTP *http.Client
}

// New 构造离线沙箱执行客户端（内网直连，不走 HTTP_PROXY；可选自签 CA）。
func New(baseURL, key, caFile string) (*Client, error) {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if !strings.HasPrefix(baseURL, "http://") && !strings.HasPrefix(baseURL, "https://") {
		return nil, errors.New("SANDBOX_URL 必须是 http(s) 地址")
	}
	if len(key) < 32 {
		return nil, errors.New("SANDBOX_KEY 必须配置且不少于 32 个字符")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("SANDBOX_CA_FILE 不含有效证书")
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &Client{
		URL:  baseURL,
		Key:  key,
		HTTP: &http.Client{Transport: transport, Timeout: 130 * time.Second},
	}, nil
}

// Exec 在断网一次性容器中执行离线命令（如解码可疑脚本、解析二进制片段、提取 IOC），返回有界结果。
func (c *Client) Exec(ctx context.Context, req Request) (*Result, error) {
	if c == nil || c.HTTP == nil {
		return nil, errors.New("未启用离线沙箱执行服务（SANDBOX_URL）")
	}
	if strings.TrimSpace(req.Cmd) == "" {
		return nil, errors.New("cmd 不能为空")
	}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL+"/exec", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.Key)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.HTTP.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("连接离线沙箱失败: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("离线沙箱拒绝执行: %s %s", resp.Status, strings.TrimSpace(string(msg)))
	}
	var res Result
	if err := json.NewDecoder(io.LimitReader(resp.Body, 512<<10)).Decode(&res); err != nil {
		return nil, fmt.Errorf("解析离线沙箱回执失败: %w", err)
	}
	return &res, nil
}
