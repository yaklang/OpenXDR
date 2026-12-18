// Package payload 定义匿名遥测载荷的类型、分桶、假名化、文本脱敏与校验。
// 发送端（server/internal/telemetry/upload）与接收端（server/cmd/telemetryd）共用本包，
// 保证同一份契约：字段名、枚举、分桶标签与脱敏令牌都在这里定义。
package payload

import (
	"encoding/json"
	"time"
)

// SchemaVersion 当前载荷结构版本。结构不兼容变更时 +1。
const SchemaVersion = 1

// 七个可勾选层。
const (
	TierProfile           = "profile"
	TierDetection         = "detection"
	TierResponse          = "response"
	TierCollection        = "collection"
	TierAIUsage           = "ai_usage"
	TierStructuredSamples = "structured_samples"
	TierTextSamples       = "text_samples"
)

// TierDef 层的展示与约束定义，供控制台与文档共用。
type TierDef struct {
	Key       string `json:"key"`
	Name      string `json:"name"`
	Desc      string `json:"desc"`
	SampleCap int    `json:"sampleCap,omitempty"`
}

// Tiers 按固定顺序列出七层。
var Tiers = []TierDef{
	{TierProfile, "安装画像", "版本、部署形态、功能开关、资产/规则规模与模型配置（模型名原样）", 0},
	{TierDetection, "检测与研判", "事件→告警→事件→结案的漏斗、规则命中与结案分布、研判运行与降级、准确率交叉表、抑制/自动化/结案复核/待办", 0},
	{TierResponse, "响应与自治", "指令、审批与 AI 审计员、硬拒绝、exec 闸门、遏制、常设规矩、修复动作、待答问题、任务会话、集成投递、诱饵", 0},
	{TierCollection, "采集健康", "采集能力状态、sensor 状态、失联与健康问题、摄入失败计数", 0},
	{TierAIUsage, "AI 用量", "ai_usages 按日×用途×模型（调用数与令牌分桶）", 0},
	{TierStructuredSamples, "结构化样本", "告警特征、结论摘要、命令形状；标识符假名化", SampleCap},
	{TierTextSamples, "脱敏文本样本", "告警 detail、研判文本、命令输出、原始事件 raw、待办/抑制/提问文本；白名单清洗", SampleCap},
}

// SampleCap 样本层每类每日封顶条数（用户确认：20）。
const SampleCap = 20

// SampleTotalCap 每类样本数组的总条数上限，防大库异常放大。
const SampleTotalCap = 2000

// TextTotalCap 每类文本样本数组的总条数上限。
const TextTotalCap = 400

// Window 聚合覆盖的 UTC 日（含首尾）。
type Window struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// Server 服务端构建与部署信息。
type Server struct {
	Version    string     `json:"version"`
	Build      string     `json:"build"`
	Commit     string     `json:"commit"`
	GoVersion  string     `json:"goVersion"`
	OS         string     `json:"os"`
	Arch       string     `json:"arch"`
	Deployment Deployment `json:"deployment"`
}

// Deployment 部署形态。
type Deployment struct {
	Mode        string `json:"mode"`
	QueueShards int    `json:"queueShards"`
}

// Consent 同意状态。
type Consent struct {
	Version       int      `json:"version"`
	Tiers         []string `json:"tiers"`
	GrantedAt     string   `json:"grantedAt"`
	GrantedByRole string   `json:"grantedByRole"`
}

// Pseudonym 假名盐版本（不传盐本身）。
type Pseudonym struct {
	SaltVersion int `json:"saltVersion"`
}

// Stats 发送端本地统计。
type Stats struct {
	Bytes          int         `json:"bytes"`
	SamplesDropped SampleDrops `json:"samplesDropped"`
}

// SampleDrops 样本丢弃原因计数。
type SampleDrops struct {
	SelfScan  int `json:"selfScan"`
	Truncated int `json:"truncated"`
	Capped    int `json:"capped"`
}

// TiersPayload 各层载荷；未勾选的层为 nil，不出现在 JSON 中。
type TiersPayload struct {
	Profile           *ProfileTier           `json:"profile,omitempty"`
	Detection         *DetectionTier         `json:"detection,omitempty"`
	Response          *ResponseTier          `json:"response,omitempty"`
	Collection        *CollectionTier        `json:"collection,omitempty"`
	AIUsage           []AIUsageRow           `json:"ai_usage,omitempty"`
	StructuredSamples *StructuredSamplesTier `json:"structured_samples,omitempty"`
	TextSamples       *TextSamplesTier       `json:"text_samples,omitempty"`
}

// Payload 一批遥测的完整载荷。
type Payload struct {
	SchemaVersion int          `json:"schemaVersion"`
	BatchID       string       `json:"batchId"`
	InstallID     string       `json:"installId"`
	SentAt        time.Time    `json:"sentAt"`
	Window        Window       `json:"window"`
	Server        Server       `json:"server"`
	Consent       Consent      `json:"consent"`
	Pseudonym     Pseudonym    `json:"pseudonym"`
	Tiers         TiersPayload `json:"tiers"`
	Stats         Stats        `json:"stats"`
}

// HasTier 判断层是否在同意列表里。
func (p *Payload) HasTier(tier string) bool {
	for _, t := range p.Consent.Tiers {
		if t == tier {
			return true
		}
	}
	return false
}

// ---------- profile ----------

type ProfileTier struct {
	Features  ProfileFeatures  `json:"features"`
	Inventory ProfileInventory `json:"inventory"`
	Rules     ProfileRules     `json:"rules"`
	Scale     ProfileScale     `json:"scale"`
	AI        ProfileAI        `json:"ai"`
}

type ProfileFeatures struct {
	ResponseEnabled    bool   `json:"responseEnabled"`
	ContainmentEnabled bool   `json:"containmentEnabled"`
	ContainmentScope   string `json:"containmentScope"`
	AITriage           bool   `json:"aiTriage"`
	AIChat             bool   `json:"aiChat"`
	DeceptionEnabled   bool   `json:"deceptionEnabled"`
	NotifyEnabled      bool   `json:"notifyEnabled"`
	NotifyFormat       string `json:"notifyFormat"`
	Selfwatch          bool   `json:"selfwatch"`
	ArchiveEnabled     bool   `json:"archiveEnabled"`
}

type ProfileInventory struct {
	AssetsTotal      string            `json:"assetsTotal"`
	AssetsOnline     string            `json:"assetsOnline"`
	AgentsWithHealth string            `json:"agentsWithHealth"`
	Sensors          string            `json:"sensors"`
	Groups           string            `json:"groups"`
	Users            string            `json:"users"`
	Zones            string            `json:"zones"`
	Integrations     string            `json:"integrations"`
	AgentVersions    map[string]string `json:"agentVersions"`
	AssetTiers       map[string]string `json:"assetTiers"`
	AssetOS          map[string]string `json:"assetOS"`
}

type ProfileRules struct {
	BuiltinTotal    int    `json:"builtinTotal"`
	BuiltinEnabled  int    `json:"builtinEnabled"`
	CustomTotal     int    `json:"customTotal"`
	CustomEnabled   int    `json:"customEnabled"`
	TemporalTotal   int    `json:"temporalTotal"`
	SignalsTotal    int    `json:"signalsTotal"`
	DisabledBuiltin string `json:"disabledBuiltin"`
}

type ProfileScale struct {
	EventsPerDay       string `json:"eventsPerDay"`
	AlertsPerDay       string `json:"alertsPerDay"`
	IncidentsPerDay    string `json:"incidentsPerDay"`
	EventRetentionDays int    `json:"eventRetentionDays"`
	ArchiveEnabled     bool   `json:"archiveEnabled"`
}

type ProfileAI struct {
	TriageModel           string          `json:"triageModel"`
	PiModel               string          `json:"piModel"`
	FallbackModels        []string        `json:"fallbackModels"`
	ProviderCount         int             `json:"providerCount"`
	Protocol              string          `json:"protocol"`
	ReasoningEffort       string          `json:"reasoningEffort"`
	ContextWindow         int             `json:"contextWindow"`
	MaxOutputTokens       int             `json:"maxOutputTokens"`
	RequestTimeoutSeconds int             `json:"requestTimeoutSeconds"`
	MaxRetries            int             `json:"maxRetries"`
	TaskMaxRunning        int             `json:"taskMaxRunning"`
	PTREnabled            bool            `json:"ptrEnabled"`
	VTAlertMin            int             `json:"vtAlertMin"`
	ExternalIntelKeysSet  ExternalKeysSet `json:"externalIntelKeysSet"`
	SolarisVersion        string          `json:"solarisVersion"`
}

type ExternalKeysSet struct {
	ThreatBook bool `json:"threatbook"`
	VT         bool `json:"vt"`
	AbuseCH    bool `json:"abusech"`
}

// ---------- detection ----------

type DetectionTier struct {
	Funnel        []FunnelRow        `json:"funnel"`
	Rules         []RuleRow          `json:"rules"`
	TriageRuns    []TriageRunRow     `json:"triageRuns"`
	TriageTools   []TriageToolRow    `json:"triageTools"`
	Verdicts      []VerdictRow       `json:"verdicts"`
	Accuracy      []AccuracyRow      `json:"accuracy"`
	Suppressions  []SuppressionRow   `json:"suppressions"`
	Automation    []AutomationRow    `json:"automation"`
	ClosureReview []ClosureReviewRow `json:"closureReview"`
	Findings      []FindingRow       `json:"findings"`
}

type FunnelRow struct {
	Day                    string            `json:"day"`
	Events                 string            `json:"events"`
	EventsByClass          map[string]string `json:"eventsByClass"`
	EventsBySource         map[string]string `json:"eventsBySource"`
	AlertsRaw              string            `json:"alertsRaw"`
	AlertsDedup            string            `json:"alertsDedup"`
	IncidentsCreated       string            `json:"incidentsCreated"`
	IncidentsClosed        string            `json:"incidentsClosed"`
	IncidentsFalsePositive string            `json:"incidentsFalsePositive"`
	IncidentsAuthorized    string            `json:"incidentsAuthorized"`
	IncidentsOpenAtEnd     string            `json:"incidentsOpenAtEnd"`
	ClosedByKind           map[string]string `json:"closedByKind"`
}

type RuleRow struct {
	Day                 string `json:"day"`
	RuleID              string `json:"ruleId"`
	RuleKind            string `json:"ruleKind"`
	Severity            int    `json:"severity"`
	AlertsRaw           string `json:"alertsRaw"`
	AlertsDedup         string `json:"alertsDedup"`
	SuppressedHits      string `json:"suppressedHits"`
	ClosedMalicious     string `json:"closedMalicious"`
	ClosedFalsePositive string `json:"closedFalsePositive"`
	ClosedAuthorized    string `json:"closedAuthorized"`
	ClosedBenignAuto    string `json:"closedBenignAuto"`
}

type TriageRunRow struct {
	Day               string `json:"day"`
	Model             string `json:"model"`
	Trigger           string `json:"trigger"`
	Status            string `json:"status"`
	ErrorCode         string `json:"errorCode"`
	Runs              string `json:"runs"`
	DurationMsP50     string `json:"durationMsP50"`
	DurationMsP95     string `json:"durationMsP95"`
	ModelMsP95        string `json:"modelMsP95"`
	ToolMsP95         string `json:"toolMsP95"`
	ModelCalls        string `json:"modelCalls"`
	ToolCalls         string `json:"toolCalls"`
	ToolErrors        string `json:"toolErrors"`
	ValidationBounces string `json:"validationBounces"`
	DelegationCount   string `json:"delegationCount"`
	InputTokens       string `json:"inputTokens"`
	OutputTokens      string `json:"outputTokens"`
	CacheReadTokens   string `json:"cacheReadTokens"`
	CacheWriteTokens  string `json:"cacheWriteTokens"`
	ReasoningTokens   string `json:"reasoningTokens"`
}

type TriageToolRow struct {
	Day       string `json:"day"`
	Tool      string `json:"tool"`
	Calls     string `json:"calls"`
	Errors    string `json:"errors"`
	Truncated string `json:"truncated"`
}

type VerdictRow struct {
	Day             string `json:"day"`
	Model           string `json:"model"`
	Verdict         string `json:"verdict"`
	Source          string `json:"source"`
	Confidence      string `json:"confidence"`
	Downgraded      bool   `json:"downgraded"`
	DowngradeSource string `json:"downgradeSource"`
	Revisions       string `json:"revisions"`
}

type AccuracyRow struct {
	Day        string `json:"day"`
	Scope      string `json:"scope"`
	Key        string `json:"key"`
	Reviewed   string `json:"reviewed"`
	AIBenign   string `json:"aiBenign"`
	Missed     string `json:"missed"`
	AIAlarm    string `json:"aiAlarm"`
	FalseAlarm string `json:"falseAlarm"`
	Authorized string `json:"authorized"`
	Adopted    string `json:"adopted"`
	Auto       string `json:"auto"`
}

type SuppressionRow struct {
	Day            string `json:"day"`
	RuleID         string `json:"ruleId"`
	Status         string `json:"status"`
	CreatedByKind  string `json:"createdByKind"`
	ReviewedByKind string `json:"reviewedByKind"`
	MatchedCount   string `json:"matchedCount"`
}

type AutomationRow struct {
	Day           string `json:"day"`
	Kind          string `json:"kind"`
	MatchedAlerts string `json:"matchedAlerts"`
	CreatedByKind string `json:"createdByKind"`
	Revoked       string `json:"revoked"`
	RevokeCause   string `json:"revokeCause"`
}

type ClosureReviewRow struct {
	Day        string `json:"day"`
	Preset     string `json:"preset"`
	Approved   string `json:"approved"`
	Rejected   string `json:"rejected"`
	RejectCode string `json:"rejectCode"`
}

type FindingRow struct {
	Day            string `json:"day"`
	Status         string `json:"status"`
	Severity       string `json:"severity"`
	WorkOwner      string `json:"workOwner"`
	ResolvedByKind string `json:"resolvedByKind"`
	Count          string `json:"count"`
}

// ---------- response ----------

type ResponseTier struct {
	Commands          []CommandRow          `json:"commands"`
	Approvals         []ApprovalRow         `json:"approvals"`
	AIReviews         []AIReviewRow         `json:"aiReviews"`
	HardDeny          []HardDenyRow         `json:"hardDeny"`
	ExecGate          []ExecGateRow         `json:"execGate"`
	Containments      []ContainmentRow      `json:"containments"`
	ContainmentStatus *ContainmentStatusRow `json:"containmentStatus,omitempty"`
	StandingRules     []StandingRuleRow     `json:"standingRules"`
	RepairActions     []RepairActionRow     `json:"repairActions"`
	Questions         []QuestionRow         `json:"questions"`
	Tasks             []TaskRow             `json:"tasks"`
	Sessions          []SessionRow          `json:"sessions"`
	Integrations      []IntegrationRow      `json:"integrations"`
	Deception         []DeceptionRow        `json:"deception"`
}

type CommandRow struct {
	Day          string `json:"day"`
	Kind         string `json:"kind"`
	Status       string `json:"status"`
	IssuedByKind string `json:"issuedByKind"`
	Count        string `json:"count"`
	ExitZero     string `json:"exitZero"`
	Truncated    string `json:"truncated"`
}

type ApprovalRow struct {
	Day           string `json:"day"`
	Origin        string `json:"origin"`
	Status        string `json:"status"`
	DecidedByKind string `json:"decidedByKind"`
	Async         bool   `json:"async"`
	Count         string `json:"count"`
}

type AIReviewRow struct {
	Day     string `json:"day"`
	Verdict string `json:"verdict"`
	Failed  bool   `json:"failed"`
	Count   string `json:"count"`
}

type HardDenyRow struct {
	Day   string `json:"day"`
	Rule  string `json:"rule"`
	Count string `json:"count"`
}

type ExecGateRow struct {
	Day    string `json:"day"`
	Action string `json:"action"`
	Origin string `json:"origin"`
	Count  string `json:"count"`
}

type ContainmentRow struct {
	Day           string `json:"day"`
	Kind          string `json:"kind"`
	State         string `json:"state"`
	Role          string `json:"role"`
	DecidedByKind string `json:"decidedByKind"`
	LiftedByKind  string `json:"liftedByKind"`
	Reviews       string `json:"reviews"`
	Count         string `json:"count"`
}

type ContainmentStatusRow struct {
	Day              string `json:"day"`
	Enabled          bool   `json:"enabled"`
	Scope            string `json:"scope"`
	TTLHours         int    `json:"ttlHours"`
	MaxPerHour       int    `json:"maxPerHour"`
	ExecutedLastHour string `json:"executedLastHour"`
	HeldLastHour     string `json:"heldLastHour"`
	Active           string `json:"active"`
	Pending          string `json:"pending"`
	Tripped          bool   `json:"tripped"`
}

type StandingRuleRow struct {
	Day    string `json:"day"`
	Tier   string `json:"tier"`
	Status string `json:"status"`
	Count  string `json:"count"`
}

type RepairActionRow struct {
	Day    string `json:"day"`
	Action string `json:"action"`
	Count  string `json:"count"`
}

type QuestionRow struct {
	Day            string `json:"day"`
	Kind           string `json:"kind"`
	SubjectKind    string `json:"subjectKind"`
	Status         string `json:"status"`
	Choice         string `json:"choice"`
	AnsweredByKind string `json:"answeredByKind"`
	Count          string `json:"count"`
}

type TaskRow struct {
	Day    string `json:"day"`
	Status string `json:"status"`
	Count  string `json:"count"`
}

type SessionRow struct {
	Day    string `json:"day"`
	Kind   string `json:"kind"`
	Status string `json:"status"`
	Count  string `json:"count"`
}

type IntegrationRow struct {
	Day               string `json:"day"`
	Enabled           bool   `json:"enabled"`
	Subscriptions     string `json:"subscriptions"`
	DeliveriesPending string `json:"deliveriesPending"`
	DeliveriesFailed  string `json:"deliveriesFailed"`
	DeliveriesDead    string `json:"deliveriesDead"`
	AttemptsOk        string `json:"attemptsOk"`
	AttemptsFailed    string `json:"attemptsFailed"`
}

type DeceptionRow struct {
	Day          string `json:"day"`
	Kind         string `json:"kind"`
	Status       string `json:"status"`
	InstallState string `json:"installState"`
	Count        string `json:"count"`
}

// ---------- collection ----------

type CollectionTier struct {
	Capabilities []CapabilityRow `json:"capabilities"`
	Sensors      []SensorRow     `json:"sensors"`
	Liveness     LivenessRow     `json:"liveness"`
	Ingest       IngestRow       `json:"ingest"`
}

type CapabilityRow struct {
	Day        string `json:"day"`
	Capability string `json:"capability"`
	State      string `json:"state"`
	PathKind   string `json:"pathKind"`
	Silent     bool   `json:"silent"`
	HasReason  bool   `json:"hasReason"`
	ReasonKind string `json:"reasonKind"`
	Rebuilds   string `json:"rebuilds"`
	Recoveries string `json:"recoveries"`
	Hosts      string `json:"hosts"`
}

type SensorRow struct {
	Day                string `json:"day"`
	Backend            string `json:"backend"`
	Version            string `json:"version"`
	CapabilityState    string `json:"capabilityState"`
	Workers            string `json:"workers"`
	WorkersAliveRatio  string `json:"workersAliveRatio"`
	KernelDrops        string `json:"kernelDrops"`
	QueueDrops         string `json:"queueDrops"`
	TLSBudgetExhausted string `json:"tlsBudgetExhausted"`
	Problem            string `json:"problem"`
	Hosts              string `json:"hosts"`
}

type LivenessRow struct {
	Day                string `json:"day"`
	AssetsSilent       string `json:"assetsSilent"`
	AssetsRetired      string `json:"assetsRetired"`
	AssetsParked       string `json:"assetsParked"`
	HealthProblemHosts string `json:"healthProblemHosts"`
	ClockSkewHosts     string `json:"clockSkewHosts"`
	DroppedEventsHosts string `json:"droppedEventsHosts"`
	WriteBlockedHosts  string `json:"writeBlockedHosts"`
}

type IngestRow struct {
	Day           string `json:"day"`
	Processed     string `json:"processed"`
	Duplicates    string `json:"duplicates"`
	FailedDecode  string `json:"failedDecode"`
	FailedPoison  string `json:"failedPoison"`
	FailedProcess string `json:"failedProcess"`
	DroppedEvents string `json:"droppedEvents"`
}

// ---------- ai_usage ----------

type AIUsageRow struct {
	Day        string `json:"day"`
	Feature    string `json:"feature"`
	Model      string `json:"model"`
	Calls      string `json:"calls"`
	Input      string `json:"input"`
	Output     string `json:"output"`
	CacheRead  string `json:"cacheRead"`
	CacheWrite string `json:"cacheWrite"`
	Reasoning  string `json:"reasoning"`
}

// ---------- structured_samples ----------

type StructuredSamplesTier struct {
	AlertFeatures  []AlertFeature  `json:"alertFeatures"`
	VerdictSamples []VerdictSample `json:"verdictSamples"`
	CommandSamples []CommandSample `json:"commandSamples"`
}

type AlertFeature struct {
	Day           string         `json:"day"`
	RuleID        string         `json:"ruleId"`
	ClassUID      int            `json:"classUid"`
	Severity      int            `json:"severity"`
	Process       AlertProcess   `json:"process"`
	File          AlertFile      `json:"file"`
	Network       AlertNetwork   `json:"network"`
	DNS           AlertDNS       `json:"dns"`
	Auth          AlertAuth      `json:"auth"`
	Container     AlertContainer `json:"container"`
	MatchedFields []string       `json:"matchedFields"`
	Weight        float64        `json:"weight"`
}

type AlertProcess struct {
	Name       string `json:"name"`
	ParentName string `json:"parentName"`
	ArgvHash   string `json:"argvHash"`
	ArgvCount  int    `json:"argvCount"`
	ExeExt     string `json:"exeExt"`
}

type AlertFile struct {
	Ext   string `json:"ext"`
	Depth int    `json:"depth"`
}

type AlertNetwork struct {
	Proto     string `json:"proto"`
	DstPort   int    `json:"dstPort"`
	DstScope  string `json:"dstScope"`
	Direction string `json:"direction"`
}

type AlertDNS struct {
	QueryType     string `json:"queryType"`
	QueryHostHash string `json:"queryHostHash"`
	QueryTLD      string `json:"queryTld"`
}

type AlertAuth struct {
	Method   string `json:"method"`
	Result   string `json:"result"`
	SrcScope string `json:"srcScope"`
}

type AlertContainer struct {
	Runtime string `json:"runtime"`
}

type VerdictSample struct {
	Day            string   `json:"day"`
	Verdict        string   `json:"verdict"`
	Confidence     string   `json:"confidence"`
	Model          string   `json:"model"`
	ResponseTier   string   `json:"responseTier"`
	ActionCodes    []string `json:"actionCodes"`
	RuleIDs        []string `json:"ruleIds"`
	TriageStatus   string   `json:"triageStatus"`
	DurationBucket string   `json:"durationBucket"`
	Weight         float64  `json:"weight"`
}

type CommandSample struct {
	Day            string      `json:"day"`
	Kind           string      `json:"kind"`
	IssuedByKind   string      `json:"issuedByKind"`
	Status         string      `json:"status"`
	ExitCodeBucket string      `json:"exitCodeBucket"`
	CmdHead        CommandHead `json:"cmdHead"`
	StdoutBytes    string      `json:"stdoutBytes"`
	StderrBytes    string      `json:"stderrBytes"`
	Truncated      bool        `json:"truncated"`
}

type CommandHead struct {
	Exe   string   `json:"exe"`
	Argc  int      `json:"argc"`
	Flags []string `json:"flags"`
}

// ---------- text_samples ----------

type TextSamplesTier struct {
	AlertText       []AlertText       `json:"alertText"`
	VerdictText     []VerdictText     `json:"verdictText"`
	CommandText     []CommandText     `json:"commandText"`
	EventRaw        []EventRaw        `json:"eventRaw"`
	FindingText     []FindingText     `json:"findingText"`
	SuppressionText []SuppressionText `json:"suppressionText"`
	QuestionText    []QuestionText    `json:"questionText"`
}

type AlertText struct {
	Day            string `json:"day"`
	RuleID         string `json:"ruleId"`
	Severity       int    `json:"severity"`
	DetailScrubbed string `json:"detailScrubbed"`
}

type VerdictText struct {
	Day                   string   `json:"day"`
	Verdict               string   `json:"verdict"`
	Model                 string   `json:"model"`
	TitleScrubbed         string   `json:"titleScrubbed"`
	SummaryScrubbed       string   `json:"summaryScrubbed"`
	KillChainScrubbed     []string `json:"killChainScrubbed"`
	ChangeSummaryScrubbed string   `json:"changeSummaryScrubbed"`
	AccuracyKind          string   `json:"accuracyKind"`
}

type CommandText struct {
	Day            string `json:"day"`
	Kind           string `json:"kind"`
	Status         string `json:"status"`
	ExitCodeBucket string `json:"exitCodeBucket"`
	CmdScrubbed    string `json:"cmdScrubbed"`
	StdoutScrubbed string `json:"stdoutScrubbed"`
	StderrScrubbed string `json:"stderrScrubbed"`
	Truncated      bool   `json:"truncated"`
}

type EventRaw struct {
	Day         string `json:"day"`
	ClassUID    int    `json:"classUid"`
	Source      string `json:"source"`
	RawScrubbed string `json:"rawScrubbed"`
}

type FindingText struct {
	Day            string `json:"day"`
	Status         string `json:"status"`
	Severity       string `json:"severity"`
	TitleScrubbed  string `json:"titleScrubbed"`
	DetailScrubbed string `json:"detailScrubbed"`
}

type SuppressionText struct {
	Day            string `json:"day"`
	RuleID         string `json:"ruleId"`
	Status         string `json:"status"`
	ReasonScrubbed string `json:"reasonScrubbed"`
}

type QuestionText struct {
	Day             string `json:"day"`
	Kind            string `json:"kind"`
	SubjectKind     string `json:"subjectKind"`
	Choice          string `json:"choice"`
	SubjectScrubbed string `json:"subjectScrubbed"`
	ContentScrubbed string `json:"contentScrubbed"`
}

// Marshal 序列化载荷（不带缩进）。
func (p *Payload) Marshal() ([]byte, error) {
	return json.Marshal(p)
}
