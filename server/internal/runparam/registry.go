// Package runparam 运营参数注册表：运营中常调的阈值与开关在控制台「系统设置 → 运行参数」改，
// 存 settings 表（每项一行 runparam.<键>），各节点轮询生效，改动落审计。
// 环境变量仍然有效，非空即为锁定值，控制台只读——已有部署升级后行为不变。
// 启动、密钥、拓扑与路径类配置不在这里，仍只走环境变量。
package runparam

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"openxdr/server/internal/maintenance"
)

// Type 取值类型
type Type string

const (
	Int  Type = "int"
	Bool Type = "bool"
	Text Type = "text"
)

// Param 一个运营参数。Key 即环境变量名
type Param struct {
	Key     string `json:"key"`
	Group   string `json:"group"`
	Type    Type   `json:"type"`
	Default string `json:"default"`
	// Int 的取值范围（含两端）与单位：seconds / minutes / hours / days / percent / count / tokens / mb
	Min  int    `json:"min"`
	Max  int    `json:"max"`
	Unit string `json:"unit,omitempty"`
	// 改了要重启 server 才生效；其余各节点下一轮轮询（约 10 秒）后重建相关后台任务
	Restart bool `json:"restart,omitempty"`
	// Text 的额外校验，空值总是合法（表示关闭或用默认）
	check func(string) error
}

const (
	GroupDetection  = "detection"
	GroupOperations = "operations"
	GroupAI         = "ai"
	GroupSession    = "session"
	GroupResponse   = "response"
	GroupIntel      = "intel"
)

// Registry 已迁到控制台的参数。新增参数在这里登记，并在 main.go 里改为经 Store 读取
var Registry = []Param{
	{Key: "ALERT_DEDUP_WINDOW_MINUTES", Group: GroupDetection, Type: Int, Default: "5", Min: 1, Max: 1440, Unit: "minutes", Restart: true},
	{Key: "CORRELATE_WINDOW_MINUTES", Group: GroupDetection, Type: Int, Default: "30", Min: 1, Max: 1440, Unit: "minutes"},
	{Key: "CORRELATE_RECUR_HOURS", Group: GroupDetection, Type: Int, Default: "24", Min: 0, Max: 720, Unit: "hours"},
	{Key: "CORRELATE_RECUR_COARSE", Group: GroupDetection, Type: Bool, Default: "true"},
	{Key: "CORRELATE_MAX_GRAPH_NODES", Group: GroupDetection, Type: Int, Default: "500", Min: 10, Max: 100000, Unit: "count"},
	{Key: "UEBA_LEARNING_DAYS", Group: GroupDetection, Type: Int, Default: "7", Min: 0, Max: 365, Unit: "days"},
	{Key: "BEACON_ENABLED", Group: GroupDetection, Type: Bool, Default: "true"},
	{Key: "SUPPRESSION_RETRO_CLOSE_MINUTES", Group: GroupDetection, Type: Int, Default: "10", Min: 0, Max: 1440, Unit: "minutes"},
	{Key: "AUTO_CLOSE_BENIGN_DAYS", Group: GroupDetection, Type: Int, Default: "7", Min: 0, Max: 3650, Unit: "days"},
	{Key: "FP_SUPPRESS_MIN_COUNT", Group: GroupDetection, Type: Int, Default: "5", Min: 0, Max: 100000, Unit: "count"},
	{Key: "FP_SUPPRESS_MIN_RATIO", Group: GroupDetection, Type: Int, Default: "90", Min: 0, Max: 100, Unit: "percent"},
	{Key: "FP_SUPPRESS_WINDOW_DAYS", Group: GroupDetection, Type: Int, Default: "30", Min: 1, Max: 3650, Unit: "days"},
	{Key: "FP_SUPPRESS_DAYS", Group: GroupDetection, Type: Int, Default: "30", Min: 1, Max: 90, Unit: "days"},
	{Key: "FP_SUPPRESS_COOLDOWN_DAYS", Group: GroupDetection, Type: Int, Default: "30", Min: 0, Max: 3650, Unit: "days"},
	{Key: "AGENT_SILENT_MINUTES", Group: GroupDetection, Type: Int, Default: "10", Min: 1, Max: 10080, Unit: "minutes"},
	{Key: "COLLECTOR_DROP_ALERT", Group: GroupDetection, Type: Int, Default: "1000", Min: 0, Max: 100000000, Unit: "count"},
	{Key: "AUTOMATION_AUTO_ENABLED", Group: GroupDetection, Type: Bool, Default: "true"},
	{Key: "AUTOMATION_AUTO_WINDOW_DAYS", Group: GroupDetection, Type: Int, Default: "7", Min: 1, Max: 365, Unit: "days"},
	{Key: "AUTOMATION_AUTO_MIN_DAYS", Group: GroupDetection, Type: Int, Default: "3", Min: 1, Max: 365, Unit: "days"},
	{Key: "AUTOMATION_AUTO_MIN_LOGINS", Group: GroupDetection, Type: Int, Default: "20", Min: 1, Max: 100000, Unit: "count"},
	{Key: "AUTOMATION_AUTO_AI_BENIGN", Group: GroupDetection, Type: Int, Default: "3", Min: 1, Max: 1000, Unit: "count"},
	{Key: "AUTOMATION_AUTO_TTL_DAYS", Group: GroupDetection, Type: Int, Default: "30", Min: 1, Max: 365, Unit: "days"},
	// 0 关闭认证失败族事件的未得手核验结案
	{Key: "ATTEMPT_QUIET_HOURS", Group: GroupDetection, Type: Int, Default: "6", Min: 0, Max: 720, Unit: "hours"},

	{Key: "MAINTENANCE_WINDOW", Group: GroupOperations, Type: Text, Default: "", check: checkWindow},
	{Key: "MAINTENANCE_TZ", Group: GroupOperations, Type: Text, Default: "Asia/Shanghai", check: checkTZ},
	{Key: "MAINTENANCE_EXCLUDE", Group: GroupOperations, Type: Text, Default: ""},
	{Key: "AGENT_AUTO_UPGRADE", Group: GroupOperations, Type: Bool, Default: "true"},
	{Key: "RETENTION_DAYS", Group: GroupOperations, Type: Int, Default: "30", Min: 0, Max: 36500, Unit: "days"},
	{Key: "IDENTITY_RUN_RETENTION_DAYS", Group: GroupOperations, Type: Int, Default: "30", Min: 0, Max: 3650, Unit: "days"},
	{Key: "TEMPORAL_GAP_RETENTION_DAYS", Group: GroupOperations, Type: Int, Default: "30", Min: 0, Max: 3650, Unit: "days"},
	{Key: "CONNECTOR_INGEST_ENABLED", Group: GroupOperations, Type: Bool, Default: "false"},
	{Key: "CONNECTOR_EVENTS_PER_MINUTE", Group: GroupOperations, Type: Int, Default: "30000", Min: 512, Max: 10000000, Unit: "count"},
	{Key: "TRAFFIC_LOOKUP_ENABLED", Group: GroupOperations, Type: Bool, Default: "false"},
	// 组成员与研判也能看到未纳管地址对应的别组主机、虚拟机名称
	{Key: "DEVICE_NAMES_ACROSS_GROUPS", Group: GroupOperations, Type: Bool, Default: "false"},

	{Key: "TRIAGE_COMPLETION_GATE", Group: GroupAI, Type: Bool, Default: "true"},
	{Key: "TRIAGE_ASYNC_ENRICHMENT", Group: GroupAI, Type: Bool, Default: "true"},
	{Key: "TRIAGE_ADVERSARIAL_CHECK", Group: GroupAI, Type: Bool, Default: "true"},
	// 0 不自动研判只含连接器告警的事件
	{Key: "CONNECTOR_TRIAGE_PER_HOUR", Group: GroupAI, Type: Int, Default: "30", Min: 0, Max: 10000, Unit: "count"},
	{Key: "AI_RETRIAGE_COOLDOWN_MINUTES", Group: GroupAI, Type: Int, Default: "30", Min: 0, Max: 10080, Unit: "minutes"},
	// 0 跟着模型超时走：两倍超时，至少 30 分钟
	{Key: "NOTIFY_TRIAGE_WAIT_MINUTES", Group: GroupAI, Type: Int, Default: "0", Min: 0, Max: 1440, Unit: "minutes"},
	{Key: "AI_USAGE_SPIKE_MULTIPLE", Group: GroupAI, Type: Int, Default: "3", Min: 0, Max: 100},
	{Key: "AI_USAGE_SPIKE_MIN_TOKENS", Group: GroupAI, Type: Int, Default: "50000000", Min: 1, Max: 1000000000000, Unit: "tokens"},
	{Key: "ASSET_ANNOTATE_REFRESH_HOURS", Group: GroupAI, Type: Int, Default: "24", Min: 0, Max: 8760, Unit: "hours"},
	{Key: "SOLARIS_SESSION_TTL_DAYS", Group: GroupAI, Type: Int, Default: "14", Min: 1, Max: 3650, Unit: "days"},
	{Key: "SOLARIS_SESSION_MAX_MB", Group: GroupAI, Type: Int, Default: "2048", Min: 1, Max: 1048576, Unit: "mb"},

	{Key: "PI_MAX_TURNS", Group: GroupSession, Type: Int, Default: "500", Min: 1, Max: 1000, Unit: "count"},
	{Key: "PI_TIMEOUT_SECONDS", Group: GroupSession, Type: Int, Default: "14400", Min: 60, Max: 604800, Unit: "seconds"},
	{Key: "PI_APPROVAL_TIMEOUT_SECONDS", Group: GroupSession, Type: Int, Default: "600", Min: 10, Max: 86400, Unit: "seconds"},
	{Key: "PI_GROUP_DAILY_TOKENS", Group: GroupSession, Type: Int, Default: "0", Min: 0, Max: 1000000000000, Unit: "tokens"},
	// 0 关闭子巡检员委派
	{Key: "TASK_DELEGATION_MIN_ASSETS", Group: GroupSession, Type: Int, Default: "10", Min: 0, Max: 100000, Unit: "count"},
	{Key: "SCHEDULE_SPREAD_MINUTES", Group: GroupSession, Type: Int, Default: "15", Min: 0, Max: 1440, Unit: "minutes"},

	// 总闸 RESPONSE_ENABLED / ISOLATION_ALLOW 与指令签名只走环境变量；自主响应开关与范围在自主响应页面
	{Key: "AUTO_RESPONSE_ENABLED", Group: GroupResponse, Type: Bool, Default: "true"},
	{Key: "AUTO_RESPONSE_MIN_CONFIDENCE", Group: GroupResponse, Type: Int, Default: "90", Min: 0, Max: 100, Unit: "percent"},
	{Key: "RESPONSE_PROPOSE_MIN_CONFIDENCE", Group: GroupResponse, Type: Int, Default: "70", Min: 0, Max: 100, Unit: "percent"},
	{Key: "RESPONSE_PROPOSAL_TTL_HOURS", Group: GroupResponse, Type: Int, Default: "4", Min: 1, Max: 168, Unit: "hours"},
	{Key: "AUTO_RESPONSE_EXEMPT", Group: GroupResponse, Type: Text, Default: ""},
	{Key: "CONTAINMENT_TTL_HOURS", Group: GroupResponse, Type: Int, Default: "24", Min: 1, Max: 720, Unit: "hours"},
	// 0 等于暂停自动处置（熔断常开）
	{Key: "CONTAINMENT_MAX_PER_HOUR", Group: GroupResponse, Type: Int, Default: "10", Min: 0, Max: 1000, Unit: "count"},
	{Key: "CONTAINMENT_EDGE_HOSTS", Group: GroupResponse, Type: Text, Default: ""},

	{Key: "THREATBOOK_PER_MINUTE", Group: GroupIntel, Type: Int, Default: "5", Min: 0, Max: 10000, Unit: "count"},
	{Key: "THREATBOOK_PER_DAY", Group: GroupIntel, Type: Int, Default: "100", Min: 0, Max: 10000000, Unit: "count"},
	{Key: "VT_PER_MINUTE", Group: GroupIntel, Type: Int, Default: "4", Min: 0, Max: 10000, Unit: "count"},
	{Key: "VT_PER_DAY", Group: GroupIntel, Type: Int, Default: "500", Min: 0, Max: 10000000, Unit: "count"},
	{Key: "IPINFO_TTL_DAYS", Group: GroupIntel, Type: Int, Default: "7", Min: 1, Max: 365, Unit: "days"},
	{Key: "INTEL_CONFIRM_TTL_DAYS", Group: GroupIntel, Type: Int, Default: "90", Min: 1, Max: 3650, Unit: "days"},
	{Key: "INTEL_CONFIRM_AI_ENABLED", Group: GroupIntel, Type: Bool, Default: "false"},
	{Key: "FUZZY_MATCH_THRESHOLD", Group: GroupIntel, Type: Int, Default: "30", Min: 0, Max: 200, Unit: "count"},
}

func checkWindow(v string) error {
	_, _, err := maintenance.ParseWindow(v)
	return err
}

func checkTZ(v string) error {
	_, err := time.LoadLocation(v)
	return err
}

var byKey = func() map[string]Param {
	m := make(map[string]Param, len(Registry))
	for _, p := range Registry {
		m[p.Key] = p
	}
	return m
}()

// Lookup 按键取登记的参数
func Lookup(key string) (Param, bool) {
	p, ok := byKey[key]
	return p, ok
}

// normalize 校验并规范化取值。布尔兼容老写法 1 / 0，存成 true / false
func (p Param) normalize(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	switch p.Type {
	case Int:
		n, err := strconv.Atoi(v)
		if err != nil {
			return "", fmt.Errorf("%w：%s 必须是整数", ErrInvalid, p.Key)
		}
		if n < p.Min || n > p.Max {
			return "", fmt.Errorf("%w：%s 取 %d 到 %d", ErrInvalid, p.Key, p.Min, p.Max)
		}
		return strconv.Itoa(n), nil
	case Bool:
		switch strings.ToLower(v) {
		case "true", "1":
			return "true", nil
		case "false", "0":
			return "false", nil
		}
		return "", fmt.Errorf("%w：%s 只能是 true 或 false", ErrInvalid, p.Key)
	default:
		if len(v) > 4096 {
			return "", fmt.Errorf("%w：%s 过长", ErrInvalid, p.Key)
		}
		if v != "" && p.check != nil {
			if err := p.check(v); err != nil {
				return "", fmt.Errorf("%w：%s %v", ErrInvalid, p.Key, err)
			}
		}
		return v, nil
	}
}

// ErrLocked 由环境变量锁定的参数控制台不能改
var ErrLocked = errors.New("该项由环境变量锁定，需改部署配置")

// ErrInvalid 未登记的键或取值不合法
var ErrInvalid = errors.New("运行参数无效")
