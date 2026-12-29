// Package modelroute 定义只在服务端内存与可信 Pi 输入中传递的候选端点。
package modelroute

// Header 一条自定义请求头。Value 可能与密钥一样敏感，只在服务端内存中使用，不写日志或会话表。
type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Endpoint 绑定地址、凭据、模型与自定义请求头，切换时必须整组替换，不能跨服务复用密钥或请求头。
type Endpoint struct {
	BaseURL string   `json:"base_url"`
	APIKey  string   `json:"api_key"`
	Model   string   `json:"model"`
	Headers []Header `json:"headers,omitempty"`
}
