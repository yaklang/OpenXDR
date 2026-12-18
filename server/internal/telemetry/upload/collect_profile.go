package upload

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"openxdr/server/internal/aiconf"
	"openxdr/server/internal/airuntime"
	"openxdr/server/internal/sigma"
	"openxdr/server/internal/telemetry/payload"
)

// collector 持有单次构建的上下文：日期窗口、假名器与样本丢弃统计。
type collector struct {
	svc    *Service
	db     *sql.DB
	ps     *payload.Pseudonymizer
	day    time.Time
	dayStr string
	from   time.Time
	to     time.Time
	stats  payload.SampleDrops

	knownUsersLoaded bool
}

// rows 执行只读 SELECT 并逐行回调；30 秒超时，出错整批失败。
func (c *collector) rows(ctx context.Context, q string, args []any, fn func(*sql.Rows) error) error {
	if c.db == nil {
		return errors.New("数据库连接为空")
	}
	qctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	rows, err := c.db.QueryContext(qctx, q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := fn(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// count 执行单值计数查询。
func (c *collector) count(ctx context.Context, q string, args ...any) (int64, error) {
	var n int64
	err := c.rows(ctx, q, args, func(rows *sql.Rows) error { return rows.Scan(&n) })
	if err != nil {
		return 0, err
	}
	return n, nil
}

// collectProfile 采集安装画像（当前快照）。
func (c *collector) collectProfile(ctx context.Context) (*payload.ProfileTier, error) {
	src := &c.svc.src
	out := &payload.ProfileTier{}

	// 功能开关
	out.Features.ResponseEnabled = src.ResponseEnabled
	out.Features.ContainmentEnabled = src.ContainmentEnabled
	out.Features.ContainmentScope = normalizeContainmentScope(src.ContainmentScope)
	if src.AIConfig != nil {
		cfg := src.AIConfig()
		out.Features.AITriage = strings.TrimSpace(cfg.Model) != ""
		out.Features.AIChat = strings.TrimSpace(cfg.PiModel) != ""
		out.AI = profileAIConfig(cfg)
	} else {
		out.AI = profileAIConfig(aiconf.Config{})
	}
	if src.DecoyEnabled != nil {
		out.Features.DeceptionEnabled = src.DecoyEnabled(ctx)
	}
	if src.NotifyTarget != nil {
		t := src.NotifyTarget(ctx)
		if strings.TrimSpace(t.URL) != "" {
			out.Features.NotifyEnabled = true
			out.Features.NotifyFormat = normalizeNotifyFormat(t.Format)
		}
	}
	out.Features.Selfwatch = src.Selfwatch
	out.Features.ArchiveEnabled = src.ArchiveEnabled

	// 资产与组织规模
	var assetsTotal, assetsOnline, agentsWithHealth, sensors int64
	if err := c.rows(ctx, `SELECT count(*) FILTER (WHERE retired_at IS NULL),
 count(*) FILTER (WHERE retired_at IS NULL AND silent_since IS NULL AND parked_at IS NULL),
 count(*) FILTER (WHERE retired_at IS NULL AND collector_health IS NOT NULL),
 count(*) FILTER (WHERE retired_at IS NULL AND sensor_seen IS NOT NULL)
FROM assets`, nil, func(rows *sql.Rows) error {
		return rows.Scan(&assetsTotal, &assetsOnline, &agentsWithHealth, &sensors)
	}); err != nil {
		return nil, fmt.Errorf("资产规模查询失败: %w", err)
	}
	var groups, users, zones, integrations int64
	for _, q := range []struct {
		table string
		dst   *int64
	}{
		{"groups", &groups}, {"users", &users}, {"zones", &zones}, {"integrations", &integrations},
	} {
		n, err := c.count(ctx, `SELECT count(*) FROM `+q.table)
		if err != nil {
			return nil, fmt.Errorf("%s 规模查询失败: %w", q.table, err)
		}
		*q.dst = n
	}
	out.Inventory = payload.ProfileInventory{
		AssetsTotal:      payload.BucketCount(assetsTotal),
		AssetsOnline:     payload.BucketCount(assetsOnline),
		AgentsWithHealth: payload.BucketCount(agentsWithHealth),
		Sensors:          payload.BucketCount(sensors),
		Groups:           payload.BucketCount(groups),
		Users:            payload.BucketCount(users),
		Zones:            payload.BucketCount(zones),
		Integrations:     payload.BucketCount(integrations),
		AgentVersions:    map[string]string{},
		AssetTiers:       map[string]string{},
		AssetOS:          map[string]string{},
	}
	if err := c.rows(ctx, `SELECT coalesce(agent_version,''), count(*) FROM assets WHERE retired_at IS NULL GROUP BY 1`, nil, func(rows *sql.Rows) error {
		var v string
		var n int64
		if err := rows.Scan(&v, &n); err != nil {
			return err
		}
		out.Inventory.AgentVersions[v] = payload.BucketCount(n)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("agent 版本分布查询失败: %w", err)
	}
	// 档位与系统先累加原始计数，再统一分桶
	tierCounts := map[string]int64{}
	if err := c.rows(ctx, `SELECT coalesce(response_tier,''), count(*) FROM assets WHERE retired_at IS NULL GROUP BY 1`, nil, func(rows *sql.Rows) error {
		var v string
		var n int64
		if err := rows.Scan(&v, &n); err != nil {
			return err
		}
		tierCounts[normalizeAssetTier(v)] += n
		return nil
	}); err != nil {
		return nil, fmt.Errorf("资产档位分布查询失败: %w", err)
	}
	for k, n := range tierCounts {
		out.Inventory.AssetTiers[k] = payload.BucketCount(n)
	}
	osCounts := map[string]int64{}
	if err := c.rows(ctx, `SELECT coalesce(os,''), count(*) FROM assets WHERE retired_at IS NULL GROUP BY 1`, nil, func(rows *sql.Rows) error {
		var v string
		var n int64
		if err := rows.Scan(&v, &n); err != nil {
			return err
		}
		osCounts[normalizeOS(v)] += n
		return nil
	}); err != nil {
		return nil, fmt.Errorf("资产系统分布查询失败: %w", err)
	}
	for k, n := range osCounts {
		out.Inventory.AssetOS[k] = payload.BucketCount(n)
	}

	// 规则规模
	out.Rules = c.profileRules(ctx)

	// 规模
	scale, err := c.profileScale(ctx)
	if err != nil {
		return nil, err
	}
	out.Scale = scale

	return out, nil
}

// profileRules 从规则目录与控制台自定义规则表统计规则规模（不传正文）。
func (c *collector) profileRules(ctx context.Context) payload.ProfileRules {
	var out payload.ProfileRules
	if c.svc.src.Rules == nil {
		return out
	}
	disabled := map[string]bool{}
	if o, ok := c.svc.src.Rules.(*sigma.Overlay); ok {
		disabled = o.Disabled()
	}
	builtinIDs := map[string]bool{}
	customFromCatalog := 0
	for _, r := range c.svc.src.Rules.Rules() {
		if r == nil {
			continue
		}
		if r.Custom {
			customFromCatalog++
		} else if r.Kind != "" || strings.HasPrefix(r.ID, "temporal:") {
			out.TemporalTotal++
		} else {
			out.BuiltinTotal++
			builtinIDs[r.ID] = true
		}
		if r.Signal {
			out.SignalsTotal++
		}
	}
	disabledBuiltin := 0
	for id := range disabled {
		if builtinIDs[id] {
			disabledBuiltin++
		}
	}
	out.BuiltinEnabled = out.BuiltinTotal - disabledBuiltin
	if out.BuiltinEnabled < 0 {
		out.BuiltinEnabled = 0
	}
	out.DisabledBuiltin = payload.BucketCount(int64(disabledBuiltin))

	// 自定义规则总数/启用数优先取库（含被停用的），查询失败退回目录计数
	customTotal, customEnabled := customFromCatalog, customFromCatalog
	if n, err := c.count(ctx, `SELECT count(*) FROM custom_rules`); err == nil {
		if en, err := c.count(ctx, `SELECT count(*) FROM custom_rules WHERE enabled`); err == nil {
			customTotal, customEnabled = int(n), int(en)
		}
	}
	out.CustomTotal = customTotal
	out.CustomEnabled = customEnabled
	return out
}

// profileScale 近 7 日（含昨日）日均规模与保留配置。
func (c *collector) profileScale(ctx context.Context) (payload.ProfileScale, error) {
	out := payload.ProfileScale{
		EventRetentionDays: c.svc.src.RetentionDays,
		ArchiveEnabled:     c.svc.src.ArchiveEnabled,
	}
	// 事件量：按日分区 pg_class.reltuples 估算，7 日均值
	names := make([]string, 0, 7)
	for i := 6; i >= 0; i-- {
		d := c.day.AddDate(0, 0, -i)
		names = append(names, "events_p"+d.Format("20060102"))
	}
	var eventsSum float64
	if err := c.rows(ctx, `SELECT coalesce(sum(greatest(reltuples, 0)), 0) FROM pg_class WHERE relname = ANY($1)`, []any{names}, func(rows *sql.Rows) error {
		return rows.Scan(&eventsSum)
	}); err != nil {
		return out, fmt.Errorf("事件规模估算失败: %w", err)
	}
	weekFrom := c.day.AddDate(0, 0, -6)
	weekTo := c.to
	var alerts, incidents int64
	if err := c.rows(ctx, `SELECT count(*) FROM alerts WHERE ts >= $1 AND ts < $2`, []any{weekFrom, weekTo}, func(rows *sql.Rows) error {
		return rows.Scan(&alerts)
	}); err != nil {
		return out, fmt.Errorf("告警规模查询失败: %w", err)
	}
	if err := c.rows(ctx, `SELECT count(*) FROM incidents WHERE created_at >= $1 AND created_at < $2`, []any{weekFrom, weekTo}, func(rows *sql.Rows) error {
		return rows.Scan(&incidents)
	}); err != nil {
		return out, fmt.Errorf("事件规模查询失败: %w", err)
	}
	out.EventsPerDay = payload.BucketCount(int64(eventsSum / 7))
	out.AlertsPerDay = payload.BucketCount(int64(float64(alerts) / 7))
	out.IncidentsPerDay = payload.BucketCount(int64(float64(incidents) / 7))
	return out, nil
}

// profileAIConfig 从 AI 配置提取画像（模型名原样，不传密钥/地址）。
func profileAIConfig(cfg aiconf.Config) payload.ProfileAI {
	fallbacks := []string{}
	seen := map[string]bool{}
	for _, m := range strings.Split(cfg.FallbackModels, ",") {
		m = strings.TrimSpace(m)
		if m != "" && !seen[m] {
			seen[m] = true
			fallbacks = append(fallbacks, m)
		}
	}
	providers := 0
	for _, p := range cfg.Providers {
		if p.Enabled {
			providers++
		}
	}
	return payload.ProfileAI{
		TriageModel:           cfg.Model,
		PiModel:               cfg.PiModel,
		FallbackModels:        fallbacks,
		ProviderCount:         providers,
		Protocol:              aiconf.NormalizeProtocol(cfg.Protocol),
		ReasoningEffort:       cfg.ReasoningEffort,
		ContextWindow:         cfg.EffectiveContextWindow(),
		MaxOutputTokens:       cfg.EffectiveMaxOutputTokens(),
		RequestTimeoutSeconds: cfg.EffectiveRequestTimeoutSeconds(),
		MaxRetries:            cfg.EffectiveMaxRetries(),
		TaskMaxRunning:        cfg.EffectiveTaskMaxRunning(),
		PTREnabled:            cfg.PTR,
		VTAlertMin:            cfg.VTAlertMin,
		ExternalIntelKeysSet: payload.ExternalKeysSet{
			ThreatBook: strings.TrimSpace(cfg.ThreatBookKey) != "",
			VT:         strings.TrimSpace(cfg.VTKey) != "",
			AbuseCH:    strings.TrimSpace(cfg.AbuseCHKey) != "",
		},
		SolarisVersion: airuntime.SolarisAgentVersion(),
	}
}

func normalizeContainmentScope(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "lab", "production", "all":
		return strings.ToLower(strings.TrimSpace(s))
	default:
		return ""
	}
}

func normalizeNotifyFormat(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "generic", "dingtalk", "feishu", "wecom":
		return strings.ToLower(strings.TrimSpace(s))
	default:
		return "generic"
	}
}

func normalizeAssetTier(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "lab", "production", "core":
		return strings.ToLower(strings.TrimSpace(s))
	default:
		return ""
	}
}

func normalizeOS(s string) string {
	l := strings.ToLower(strings.TrimSpace(s))
	switch {
	case l == "windows" || strings.HasPrefix(l, "win"):
		return "windows"
	case strings.Contains(l, "linux"):
		return "linux"
	default:
		return "other"
	}
}

// decodeRaw 把 jsonb 列或字符串解析为 map；空或非法返回 nil。
func decodeRaw(raw []byte) map[string]any {
	if len(raw) == 0 {
		return nil
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	return m
}
