// Package connector 通用事件接入的数据契约：第三方连接器提交的 OCSF 1.10.0 子集在这里解析、校验并按白名单投影。
// 只认已知字段，其余收进 unmapped 且不参与检测；来源、组与信任级别由接入凭据决定，不从报文取值。
package connector

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

const (
	// Source 连接器事件在 events.source 里的固定取值；是哪个集成写在 metadata.observer
	Source = "connector"
	// OCSFVersion 唯一接受的 metadata.version
	OCSFVersion = "1.10.0"
	// RulePrefix 连接器检测的规则 ID 前缀，由平台写入，报文冒充不了内置规则
	RulePrefix = "ext:"

	ClassDetectionFinding = 2004
	ClassNetworkActivity  = 4001
	ClassDNSActivity      = 4003

	MaxBatchEvents = 500
	MaxBatchBytes  = 1 << 20
	MaxEventBytes  = 64 << 10
	// 事件时间的接受范围，以服务端收到的时刻为准
	MaxAge  = 7 * 24 * time.Hour
	MaxSkew = 5 * time.Minute
)

// Origin 只能由接入服务按凭据设置，不能从报文取值。Received 是接入节点收到的时刻
type Origin struct {
	IntegrationID uuid.UUID `json:"integration_id"`
	GroupID       uuid.UUID `json:"group_id"`
	Received      time.Time `json:"received_at"`
}

func (o Origin) Valid() bool {
	return o.IntegrationID != uuid.Nil && o.GroupID != uuid.Nil && !o.Received.IsZero()
}

// Event 通过校验的一条事件
type Event struct {
	UID      string // metadata.uid，来源内唯一
	ClassUID int
	Time     time.Time
	EndTime  time.Time // 没报就等于 Time；判断迟到用它
	SrcIP    string    // 规范形式；2004 取自 evidences 里第一组端点
	DstIP    string
	// Forwarded 2004 的代理请求头所报的来源，见 ForwardedFor
	Forwarded []string
	// Proxied 其中由代理替访客向内网发起的那种，见 proxied。是不是可信的代理由 ingest 核对
	Proxied string
	// Sites 2004 的请求访问的网站，见 Sites
	Sites []string
	// ConnTuple 与 sensor 同构，端点或端口不全时为空
	ConnTuple string
	Device    Device   // 2004 的 device，其余为空
	Finding   *Finding // 只有 2004 且应直接成告警时非空
	// ContainerUID 2004 的 evidences 里第一个容器，去重时区分同一台主机上的不同容器
	ContainerUID string
	// Fields 白名单投影后的 OCSF 对象，含 unmapped，不含任何平台字段
	Fields json.RawMessage
	// Unmapped 被收进 unmapped 的顶层或嵌套路径，回给调用方
	Unmapped []string
	// Digest 收到的原始行（去掉行尾换行）的 SHA-256
	Digest [32]byte
}

type Device struct {
	UID, Hostname, IP string
}

// Finding 2004 Create 且 is_alert=true 的检测结论
type Finding struct {
	UID, AnalyticUID, Title string
	Severity                int // 平台口径 1–5
}

// LineError 批次里不合格的一行，Line 从 1 起
type LineError struct {
	Code    string `json:"code"`
	Line    int    `json:"line"`
	Field   string `json:"field,omitempty"`
	Message string `json:"message"`
}

func (e LineError) Error() string { return e.Message }

// RuleID 连接器检测在平台里的规则 ID
func RuleID(integration uuid.UUID, analyticUID string) string {
	return RulePrefix + integration.String() + ":" + analyticUID
}
