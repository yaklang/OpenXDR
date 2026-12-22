package upload

import (
	"context"
	"crypto/md5"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"openxdr/server/internal/telemetry/payload"
)

// aiUsageFeatures AI 用量用途白名单（其余归 other）。
var aiUsageFeatures = map[string]bool{
	"chat": true, "task": true, "triage": true, "triage_eval": true, "triage_adversarial": true,
	"enrichment": true, "enrichment_seed": true, "fork_seed": true, "review": true, "suppress_review": true,
	"finding_review": true, "closure_review": true, "command_review": true, "containment": true,
	"explain": true, "annotate": true, "host_import": true, "probe": true,
}

// collectAIUsage 采集 ai_usages 按日×用途×模型聚合。
func (c *collector) collectAIUsage(ctx context.Context) ([]payload.AIUsageRow, error) {
	out := []payload.AIUsageRow{}
	err := c.rows(ctx, `SELECT to_char(ts AT TIME ZONE 'UTC','YYYY-MM-DD'), coalesce(feature,''), coalesce(model,''),
 sum(calls), sum(input), sum(output), sum(cache_read), sum(cache_write), sum(reasoning)
FROM ai_usages
WHERE ts >= $1 AND ts < $2
GROUP BY 1,2,3`, []any{c.from, c.to}, func(rows *sql.Rows) error {
		var day, feature, model string
		var calls, in, outTok, cr, cw, re int64
		if err := rows.Scan(&day, &feature, &model, &calls, &in, &outTok, &cr, &cw, &re); err != nil {
			return err
		}
		if !aiUsageFeatures[feature] {
			feature = "other"
		}
		out = append(out, payload.AIUsageRow{
			Day: day, Feature: feature, Model: model,
			Calls: payload.BucketCount(calls), Input: payload.BucketTokens(in),
			Output: payload.BucketTokens(outTok), CacheRead: payload.BucketTokens(cr),
			CacheWrite: payload.BucketTokens(cw), Reasoning: payload.BucketTokens(re),
		})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("AI 用量聚合失败: %w", err)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Day != out[j].Day {
			return out[i].Day < out[j].Day
		}
		if out[i].Feature != out[j].Feature {
			return out[i].Feature < out[j].Feature
		}
		return out[i].Model < out[j].Model
	})
	return out, nil
}

// sampleGroups 通用抽样结果：每组按 md5(id) 取前 20 条，并给出组内总数用于算权重。
type sampleGroup[T any] struct {
	key   string
	total int64
	rows  []T
}

// md5Hex 用于确定性抽样排序（与 SQL md5(id::text) 一致）。
func md5Hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

// weightFor 组内总数 / 实际条数，保留 2 位小数；空返回 0。
func weightFor(total int64, actual int) float64 {
	if actual <= 0 {
		return 0
	}
	return math.Round(float64(total)/float64(actual)*100) / 100
}

// loadKnownUsers 把库中的真实账号名（users.username 与 events.username 的并集）与资产主机名注入假名器，
// 使自由文本（告警 detail、日志 message、incident 标题等）里的裸用户名、短主机名也能替换为令牌。
// 查询失败只记日志不阻断采集：剩余规则仍会保护 user@host、DOMAIN\user、路径等形态。
func (c *collector) loadKnownUsers(ctx context.Context) {
	if c.knownUsersLoaded || c.db == nil || c.ps == nil {
		return
	}
	c.knownUsersLoaded = true
	var names []string
	err := c.rows(ctx, `SELECT username FROM users
UNION
SELECT DISTINCT username FROM events WHERE username IS NOT NULL AND username <> ''
LIMIT 2000`, nil, func(rows *sql.Rows) error {
		var n string
		if err := rows.Scan(&n); err != nil {
			return err
		}
		names = append(names, n)
		return nil
	})
	if err != nil {
		return
	}
	c.ps.SetKnownUsers(names)
	var hosts []string
	if err := c.rows(ctx, `SELECT DISTINCT hostname FROM assets WHERE hostname <> '' LIMIT 5000`, nil, func(rows *sql.Rows) error {
		var n string
		if err := rows.Scan(&n); err != nil {
			return err
		}
		hosts = append(hosts, n)
		return nil
	}); err == nil {
		c.ps.SetKnownHosts(hosts)
	}
}

// ---------- structured_samples ----------

// collectStructuredSamples 采集结构化样本（告警特征、结论摘要、命令形状）。
func (c *collector) collectStructuredSamples(ctx context.Context) (*payload.StructuredSamplesTier, error) {
	c.loadKnownUsers(ctx)
	out := &payload.StructuredSamplesTier{
		AlertFeatures:  []payload.AlertFeature{},
		VerdictSamples: []payload.VerdictSample{},
		CommandSamples: []payload.CommandSample{},
	}
	var err error
	if out.AlertFeatures, err = c.sampleAlertFeatures(ctx); err != nil {
		return nil, err
	}
	if out.VerdictSamples, err = c.sampleVerdicts(ctx); err != nil {
		return nil, err
	}
	if out.CommandSamples, err = c.sampleCommands(ctx); err != nil {
		return nil, err
	}
	return out, nil
}

// alertRow 抽样用的告警行（含关联事件 raw 与资产）。
type alertRow struct {
	id         string
	ruleID     string
	severity   int
	detail     string
	eventID    string
	assetID    string
	eventRaw   map[string]any
	classUID   int
	eventIDStr string
}

// loadAlertRows 查询昨日告警（按 md5(id) 排序，每规则最多 20 条）。
func (c *collector) loadAlertRows(ctx context.Context, ruleIDFilter string) ([]alertRow, error) {
	q := `SELECT a.id::text, coalesce(a.rule_id,''), coalesce(a.severity,0), coalesce(a.detail,''),
 coalesce(a.event_id::text,''), coalesce(a.asset_id::text,''), coalesce(e.raw::text,'{}'), coalesce(e.class_uid,0)
FROM alerts a LEFT JOIN events e ON e.id = a.event_id
WHERE a.ts >= $1 AND a.ts < $2`
	args := []any{c.from, c.to}
	if ruleIDFilter != "" {
		q += ` AND a.rule_id = $3`
		args = append(args, ruleIDFilter)
	}
	q += ` ORDER BY md5(a.id::text)`
	rows := []alertRow{}
	if err := c.rows(ctx, q, args, func(r *sql.Rows) error {
		var a alertRow
		var raw string
		if err := r.Scan(&a.id, &a.ruleID, &a.severity, &a.detail, &a.eventID, &a.assetID, &raw, &a.classUID); err != nil {
			return err
		}
		a.eventRaw = decodeRaw([]byte(raw))
		rows = append(rows, a)
		return nil
	}); err != nil {
		return nil, err
	}
	return rows, nil
}

// sampleAlertFeatures 按规则分组抽样告警特征（每规则 20 条，总量 2000）。
func (c *collector) sampleAlertFeatures(ctx context.Context) ([]payload.AlertFeature, error) {
	// 先按归一化后的规则分组（原始 rule_id 可能多条情报 IOC 归为 intel:ip）
	all, err := c.loadAlertRows(ctx, "")
	if err != nil {
		return nil, fmt.Errorf("告警样本查询失败: %w", err)
	}
	groups := map[string][]alertRow{}
	totals := map[string]int64{}
	for _, a := range all {
		k := c.normalizeRuleID(a.ruleID)
		groups[k] = append(groups[k], a)
		totals[k]++
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := []payload.AlertFeature{}
	for _, k := range keys {
		rs := groups[k]
		sort.Slice(rs, func(i, j int) bool { return md5Hex(rs[i].id) < md5Hex(rs[j].id) })
		n := len(rs)
		if n > payload.SampleCap {
			c.stats.Capped += n - payload.SampleCap
			n = payload.SampleCap
		}
		w := weightFor(totals[k], n)
		for _, a := range rs[:n] {
			out = append(out, c.alertFeatureOf(a, k, w))
			if len(out) >= payload.SampleTotalCap {
				break
			}
		}
		if len(out) >= payload.SampleTotalCap {
			break
		}
	}
	return out, nil
}

// alertFeatureOf 从告警及其事件 raw 提取结构化特征。
func (c *collector) alertFeatureOf(a alertRow, normRuleID string, weight float64) payload.AlertFeature {
	raw := a.eventRaw
	proc := asMap(raw["process"])
	parent := asMap(proc["parent_process"])
	file := asMap(raw["file"])
	netInfo := asMap(raw["connection_info"])
	dst := asMap(raw["dst_endpoint"])
	src := asMap(raw["src_endpoint"])
	query := asMap(raw["query"])
	answers := asList(raw["answers"])
	user := asMap(raw["user"])
	container := asMap(raw["container"])

	cmdLine := asString(proc["cmd_line"])
	argvHash := ""
	argc := 0
	if cmdLine != "" {
		argvHash = c.ps.Argv(cmdLine)
		argc = len(strings.Fields(cmdLine))
		if argc > 64 {
			argc = 64
		}
	}
	exePath := asString(asMap(proc["file"])["path"])
	if exePath == "" {
		exePath = asString(proc["path"])
	}
	filePath := asString(file["path"])
	// 无 file.path 时尝试从 process 文件路径推断
	ext := ""
	depth := 0
	if filePath != "" {
		ext = fileExtWhitelist(filePath)
		depth = pathDepth(filePath)
	} else if exePath != "" {
		ext = exeExtWhitelist(exePath)
	}

	dstPort := asInt(dst["port"])
	if dstPort == 0 {
		dstPort = asInt(netInfo["dst_port"])
	}
	proto := normalizeNetProto(asString(netInfo["protocol_name"]))
	if proto == "" {
		proto = normalizeNetProto(asString(netInfo["proto"]))
	}
	direction := normalizeDirection(asString(netInfo["direction"]))
	dstScope := ipScope(asString(dst["ip"]))
	if dstScope == "" {
		dstScope = ipScope(asString(netInfo["dst_ip"]))
	}

	// DNS
	qType := normalizeDNSQueryType(asString(query["type"]))
	qHost := asString(query["hostname"])
	if qHost == "" && len(answers) > 0 {
		qHost = asString(asMap(answers[0])["rdata"])
	}
	qHostHash := ""
	if qHost != "" {
		qHostHash = c.ps.Host(qHost)
	}
	qTLD := hostTLD(qHost)

	// 认证
	authMethod := normalizeAuthMethod(asString(asMap(raw["login_session"])["auth_method"]))
	if authMethod == "" {
		authMethod = normalizeAuthMethod(asString(raw["auth_method"]))
	}
	result := normalizeAuthResult(asInt(raw["status_id"]))
	if result == "" {
		if asBool(raw["success"]) {
			result = "success"
		}
	}
	srcScope := ipScope(asString(src["ip"]))
	if srcScope == "" {
		srcScope = ipScope(asString(user["src_ip"]))
	}

	matched := matchedFields(raw)
	return payload.AlertFeature{
		Day:      c.dayStr,
		RuleID:   normRuleID,
		ClassUID: a.classUID,
		Severity: a.severity,
		Process: payload.AlertProcess{
			Name:       c.procName(asString(proc["name"])),
			ParentName: c.procName(asString(parent["name"])),
			ArgvHash:   argvHash,
			ArgvCount:  argc,
			ExeExt:     exeExtWhitelist(exePath),
		},
		File: payload.AlertFile{Ext: ext, Depth: depth},
		Network: payload.AlertNetwork{
			Proto: proto, DstPort: dstPort, DstScope: dstScope, Direction: direction,
		},
		DNS: payload.AlertDNS{QueryType: qType, QueryHostHash: qHostHash, QueryTLD: qTLD},
		Auth: payload.AlertAuth{
			Method: authMethod, Result: result, SrcScope: srcScope,
		},
		Container:     payload.AlertContainer{Runtime: normalizeContainerRuntime(asString(container["runtime"]))},
		MatchedFields: matched,
		Weight:        weight,
	}
}

// publicProcs 公开系统进程白名单（保留原名，其余假名）。
var publicProcs = map[string]bool{
	"bash": true, "sh": true, "dash": true, "zsh": true, "python": true, "python3": true,
	"cmd": true, "powershell": true, "pwsh": true, "sshd": true, "nginx": true, "apache2": true,
	"httpd": true, "postgres": true, "mysqld": true, "redis-server": true, "containerd": true,
	"dockerd": true, "systemd": true, "java": true, "node": true, "curl": true, "wget": true,
	"sudo": true, "su": true, "login": true, "cron": true, "atd": true, "perl": true,
	"ruby": true, "go": true,
}

func (c *collector) procName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	base := strings.ToLower(name)
	if i := strings.LastIndexAny(base, `/\`); i >= 0 {
		base = base[i+1:]
	}
	if publicProcs[base] {
		return base
	}
	return c.ps.Proc(base)
}

var exeExts = map[string]bool{
	"exe": true, "dll": true, "so": true, "bin": true, "sh": true, "py": true, "pl": true,
	"rb": true, "js": true, "ps1": true, "bat": true, "cmd": true, "vbs": true, "jar": true,
	"elf": true, "ko": true, "xz": true, "service": true,
}

var fileExts = map[string]bool{
	"exe": true, "dll": true, "so": true, "bin": true, "sh": true, "py": true, "pl": true,
	"rb": true, "js": true, "ps1": true, "bat": true, "cmd": true, "vbs": true, "jar": true,
	"elf": true, "ko": true, "xz": true, "service": true, "conf": true, "cfg": true, "ini": true,
	"yml": true, "yaml": true, "json": true, "xml": true, "txt": true, "log": true,
	"socket": true, "desktop": true, "lnk": true, "reg": true,
}

func extOf(path string) string {
	e := strings.ToLower(strings.TrimPrefix(filepath.Ext(path), "."))
	if e == "" {
		return ""
	}
	return e
}

func exeExtWhitelist(path string) string {
	e := extOf(path)
	if exeExts[e] {
		return e
	}
	return ""
}

func fileExtWhitelist(path string) string {
	e := extOf(path)
	if fileExts[e] {
		return e
	}
	return ""
}

func pathDepth(path string) int {
	d := strings.Count(path, "/") + strings.Count(path, "\\")
	if d > 32 {
		d = 32
	}
	return d
}

func normalizeNetProto(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "tcp", "tcp_v4", "tcp_v6", "6":
		return "tcp"
	case "udp", "udp_v4", "udp_v6", "17":
		return "udp"
	case "icmp", "icmpv4", "icmpv6", "1":
		return "icmp"
	case "":
		return ""
	default:
		return "other"
	}
}

func normalizeDirection(d string) string {
	switch strings.ToLower(strings.TrimSpace(d)) {
	case "inbound", "in":
		return "in"
	case "outbound", "out":
		return "out"
	case "":
		return "unknown"
	default:
		return "unknown"
	}
}

func ipScope(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "/") {
		if p, err := netip.ParsePrefix(s); err == nil {
			s = p.Addr().String()
		}
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return ""
	}
	addr = addr.Unmap()
	switch {
	case addr.IsLoopback():
		return "loopback"
	case addr.IsMulticast():
		return "multicast"
	case addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast():
		return "linklocal"
	case addr.IsPrivate():
		return "private"
	case isCGNAT(addr):
		return "cgnat"
	case addr.IsGlobalUnicast():
		return "public"
	default:
		return "other"
	}
}

func isCGNAT(a netip.Addr) bool {
	if !a.Is4() {
		return false
	}
	b := a.As4()
	return b[0] == 100 && b[1] >= 64 && b[1] <= 127
}

func normalizeDNSQueryType(t string) string {
	switch strings.ToUpper(strings.TrimSpace(t)) {
	case "A", "AAAA", "CNAME", "TXT", "PTR", "MX", "SRV", "HTTPS":
		return strings.ToUpper(strings.TrimSpace(t))
	default:
		return "other"
	}
}

var publicTLDs = map[string]bool{
	"com": true, "net": true, "org": true, "io": true, "cn": true, "ru": true, "xyz": true,
	"top": true, "info": true, "dev": true, "local": true, "internal": true, "lan": true,
	"corp": true, "cloud": true, "app": true, "co": true, "uk": true, "de": true, "jp": true,
	"fr": true, "us": true, "edu": true, "gov": true, "mil": true, "arpa": true, "biz": true,
	"me": true, "tv": true, "cc": true, "site": true, "online": true, "store": true,
	"tech": true, "ai": true, "sh": true,
}

func hostTLD(host string) string {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" {
		return ""
	}
	if i := strings.LastIndexByte(h, '.'); i >= 0 {
		t := h[i+1:]
		if publicTLDs[t] || strings.HasPrefix(t, "xn--") {
			return t
		}
		return "other"
	}
	return "other"
}

func normalizeAuthMethod(m string) string {
	switch strings.ToLower(strings.TrimSpace(m)) {
	case "password":
		return "password"
	case "publickey", "public_key":
		return "publickey"
	case "kerberos":
		return "kerberos"
	case "":
		return ""
	default:
		return "other"
	}
}

func normalizeAuthResult(statusID int) string {
	switch statusID {
	case 1:
		return "success"
	case 2:
		return "failure"
	default:
		return ""
	}
}

func normalizeContainerRuntime(r string) string {
	switch strings.ToLower(strings.TrimSpace(r)) {
	case "docker", "podman", "containerd", "cri-o", "lxc", "qemu", "nspawn":
		return strings.ToLower(strings.TrimSpace(r))
	case "":
		return ""
	default:
		return "other"
	}
}

// fieldKeyMap 事件 raw 顶层键到固定字段名映射。
var fieldKeyMap = map[string]string{
	"process":         "process",
	"file":            "file",
	"network":         "network",
	"connection_info": "network",
	"dst_endpoint":    "network",
	"query":           "dns",
	"answers":         "dns",
	"user":            "auth",
	"src_endpoint":    "auth",
	"reg_key":         "registry",
	"reg_value":       "registry",
	"module":          "module",
	"container":       "container",
	"device":          "device",
	"message":         "message",
}

// matchedFields 从事件 raw 顶层键映射规则命中的字段名，最多 8 个，去重排序。
func matchedFields(raw map[string]any) []string {
	set := map[string]bool{}
	for k := range raw {
		if name, ok := fieldKeyMap[k]; ok {
			set[name] = true
		}
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	if len(out) > 8 {
		out = out[:8]
	}
	return out
}

// sampleVerdicts 按模型抽样研判结论样本。
func (c *collector) sampleVerdicts(ctx context.Context) ([]payload.VerdictSample, error) {
	type vrow struct {
		id           string
		model        string
		verdict      string
		conf         float64
		responseTier string
		actionCodes  []string
		ruleIDs      []string
		triageStatus string
		durationMs   float64
		createdAt    string
	}
	// 以 incidents 的当前 ai_verdict 与最近 triage_run 聚合
	rows := []vrow{}
	err := c.rows(ctx, `SELECT i.id::text, coalesce(i.ai_verdict->>'model',''), coalesce(i.ai_verdict->>'verdict',''),
 coalesce((i.ai_verdict->>'confidence')::double precision, 0),
 coalesce(i.ai_verdict->>'response_tier',''),
 coalesce(i.ai_verdict->'action_codes','[]'::jsonb)::text,
 coalesce(i.ai_verdict->'rule_ids','[]'::jsonb)::text,
 coalesce(r.status,''),
 coalesce(r.duration_ms,0), coalesce(r.started_at::text, i.created_at::text)
FROM incidents i
LEFT JOIN LATERAL (
 SELECT status, duration_ms, started_at FROM triage_runs t
 WHERE t.incident_id = i.id ORDER BY t.started_at DESC LIMIT 1
) r ON true
WHERE i.ai_verdict IS NOT NULL AND i.ai_verdict->>'verdict' IN ('malicious','suspicious','benign')
  AND coalesce(i.triaged_at, i.created_at) >= $1 AND coalesce(i.triaged_at, i.created_at) < $2`, []any{c.from, c.to}, func(r *sql.Rows) error {
		var v vrow
		var actionJSON, ruleJSON string
		if err := r.Scan(&v.id, &v.model, &v.verdict, &v.conf, &v.responseTier, &actionJSON, &ruleJSON, &v.triageStatus, &v.durationMs, &v.createdAt); err != nil {
			return err
		}
		v.actionCodes = decodeStringList(actionJSON)
		v.ruleIDs = decodeStringList(ruleJSON)
		rows = append(rows, v)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("结论样本查询失败: %w", err)
	}
	groups := map[string][]vrow{}
	totals := map[string]int64{}
	for _, v := range rows {
		groups[v.model] = append(groups[v.model], v)
		totals[v.model]++
	}
	models := make([]string, 0, len(groups))
	for m := range groups {
		models = append(models, m)
	}
	sort.Strings(models)
	out := []payload.VerdictSample{}
	for _, m := range models {
		rs := groups[m]
		sort.Slice(rs, func(i, j int) bool { return md5Hex(rs[i].id) < md5Hex(rs[j].id) })
		n := len(rs)
		if n > payload.SampleCap {
			c.stats.Capped += n - payload.SampleCap
			n = payload.SampleCap
		}
		w := weightFor(totals[m], n)
		for _, v := range rs[:n] {
			codes := []string{}
			for _, code := range v.actionCodes {
				if triageActionCodes[code] {
					codes = append(codes, code)
				}
			}
			rules := []string{}
			seen := map[string]bool{}
			for _, rid := range v.ruleIDs {
				nr := c.normalizeRuleID(rid)
				if nr != "" && !seen[nr] {
					seen[nr] = true
					rules = append(rules, nr)
				}
			}
			if len(rules) == 0 {
				if rs2, err := c.ruleIDsForIncident(ctx, v.id); err == nil {
					for _, rid := range rs2 {
						nr := c.normalizeRuleID(rid)
						if nr != "" && !seen[nr] {
							seen[nr] = true
							rules = append(rules, nr)
						}
					}
				}
			}
			out = append(out, payload.VerdictSample{
				Day: c.dayStr, Verdict: normalizeVerdict(v.verdict),
				Confidence: payload.BucketConfidence(v.conf),
				Model:      v.model, ResponseTier: normalizeResponseTier(v.responseTier),
				ActionCodes: codes, RuleIDs: rules,
				TriageStatus: v.triageStatus, DurationBucket: payload.BucketMs(v.durationMs),
				Weight: w,
			})
			if len(out) >= payload.SampleTotalCap {
				break
			}
		}
		if len(out) >= payload.SampleTotalCap {
			break
		}
	}
	return out, nil
}

// triageActionCodes 建议代码目录。
var triageActionCodes = map[string]bool{
	"verify_source": true, "collect_original_records": true, "trace_process": true,
	"inspect_history": true, "inspect_baseline": true, "monitor": true, "preserve_evidence": true,
	"review_closure": true, "review_response": true, "hunt_related": true,
}

func normalizeResponseTier(t string) string {
	switch t {
	case "observe", "contain", "isolate":
		return t
	default:
		return ""
	}
}

func decodeStringList(raw string) []string {
	var out []string
	if raw == "" {
		return out
	}
	var arr []any
	if json.Unmarshal([]byte(raw), &arr) != nil {
		return out
	}
	for _, v := range arr {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// ruleIDsForIncident 查事件关联告警的规则 ID（去重）。
func (c *collector) ruleIDsForIncident(ctx context.Context, incidentID string) ([]string, error) {
	var out []string
	err := c.rows(ctx, `SELECT DISTINCT rule_id FROM alerts WHERE incident_id::text = $1`, []any{incidentID}, func(rows *sql.Rows) error {
		var id string
		if err := rows.Scan(&id); err != nil {
			return err
		}
		out = append(out, id)
		return nil
	})
	return out, err
}

// sampleCommands 按 kind 抽样指令形状。
func (c *collector) sampleCommands(ctx context.Context) ([]payload.CommandSample, error) {
	type crow struct {
		id        string
		kind      string
		issuedBy  string
		status    string
		exitCode  sql.NullInt64
		cmd       string
		stdoutLen int64
		stderrLen int64
		truncated bool
	}
	rows := []crow{}
	err := c.rows(ctx, `SELECT id::text, coalesce(kind,''), coalesce(issued_by,''), coalesce(status,''),
 exit_code, coalesce(cmd,''), coalesce(length(stdout),0), coalesce(length(stderr),0), coalesce(truncated,false)
FROM commands WHERE created_at >= $1 AND created_at < $2`, []any{c.from, c.to}, func(r *sql.Rows) error {
		var v crow
		if err := r.Scan(&v.id, &v.kind, &v.issuedBy, &v.status, &v.exitCode, &v.cmd, &v.stdoutLen, &v.stderrLen, &v.truncated); err != nil {
			return err
		}
		rows = append(rows, v)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("指令样本查询失败: %w", err)
	}
	groups := map[string][]crow{}
	totals := map[string]int64{}
	for _, v := range rows {
		k := normalizeCommandKind(v.kind)
		groups[k] = append(groups[k], v)
		totals[k]++
	}
	kinds := make([]string, 0, len(groups))
	for k := range groups {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	out := []payload.CommandSample{}
	for _, k := range kinds {
		rs := groups[k]
		sort.Slice(rs, func(i, j int) bool { return md5Hex(rs[i].id) < md5Hex(rs[j].id) })
		n := len(rs)
		if n > payload.SampleCap {
			c.stats.Capped += n - payload.SampleCap
			n = payload.SampleCap
		}
		w := weightFor(totals[k], n)
		_ = w
		for _, v := range rs[:n] {
			out = append(out, payload.CommandSample{
				Day: c.dayStr, Kind: k, IssuedByKind: commandIssuedByKind(v.issuedBy),
				Status: commandStatus(v.status), ExitCodeBucket: exitCodeBucket(v.exitCode),
				CmdHead:     c.commandHead(v.cmd),
				StdoutBytes: payload.BucketCount(v.stdoutLen), StderrBytes: payload.BucketCount(v.stderrLen),
				Truncated: v.truncated,
			})
			if len(out) >= payload.SampleTotalCap {
				break
			}
		}
		if len(out) >= payload.SampleTotalCap {
			break
		}
	}
	return out, nil
}

func exitCodeBucket(c sql.NullInt64) string {
	if !c.Valid {
		return "none"
	}
	if c.Int64 == 0 {
		return "0"
	}
	return "nonzero"
}

// commandHead 提取命令可执行名、参数个数与选项名列表（值不传，最多 8 个）。
func (c *collector) commandHead(cmd string) payload.CommandHead {
	fields := strings.Fields(cmd)
	if len(fields) == 0 {
		return payload.CommandHead{Flags: []string{}}
	}
	exe := fields[0]
	exeBase := strings.ToLower(exe)
	if i := strings.LastIndexAny(exeBase, `/\`); i >= 0 {
		exeBase = exeBase[i+1:]
	}
	if publicProcs[exeBase] {
		exe = exeBase
	} else {
		exe = c.ps.Proc(exeBase)
	}
	flags := []string{}
	seen := map[string]bool{}
	for _, f := range fields[1:] {
		if !strings.HasPrefix(f, "-") || len(f) < 2 {
			continue
		}
		name := flagName(f)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		flags = append(flags, name)
		if len(flags) >= 8 {
			break
		}
	}
	return payload.CommandHead{Exe: exe, Argc: len(fields) - 1, Flags: flags}
}

// flagName 只取选项名，绝不带值：长选项取到 = 为止且须是字母数字和连字符；
// 短选项只留首字母，`-pSecret`、`-h10.0.0.1` 这类粘连写法的值一律丢掉。不像选项的返回空。
func flagName(f string) string {
	if long, ok := strings.CutPrefix(f, "--"); ok {
		long, _, _ = strings.Cut(long, "=")
		if long == "" || len(long) > 30 || strings.TrimLeft(long, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-") != "" {
			return ""
		}
		return "--" + long
	}
	c := f[1]
	if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
		return ""
	}
	return f[:2]
}

// ---------- text_samples ----------

// collectTextSamples 采集脱敏文本样本。
func (c *collector) collectTextSamples(ctx context.Context) (*payload.TextSamplesTier, error) {
	c.loadKnownUsers(ctx)
	out := &payload.TextSamplesTier{
		AlertText:       []payload.AlertText{},
		VerdictText:     []payload.VerdictText{},
		CommandText:     []payload.CommandText{},
		EventRaw:        []payload.EventRaw{},
		FindingText:     []payload.FindingText{},
		SuppressionText: []payload.SuppressionText{},
		QuestionText:    []payload.QuestionText{},
	}
	var err error
	if out.AlertText, err = c.textAlert(ctx); err != nil {
		return nil, err
	}
	if out.VerdictText, err = c.textVerdict(ctx); err != nil {
		return nil, err
	}
	if out.CommandText, err = c.textCommand(ctx); err != nil {
		return nil, err
	}
	if out.EventRaw, err = c.textEventRaw(ctx); err != nil {
		return nil, err
	}
	if out.FindingText, err = c.textFinding(ctx); err != nil {
		return nil, err
	}
	if out.SuppressionText, err = c.textSuppression(ctx); err != nil {
		return nil, err
	}
	if out.QuestionText, err = c.textQuestion(ctx); err != nil {
		return nil, err
	}
	return out, nil
}

// scrubSample 清洗单条文本并自检；截断到 max 字节；返回清洗文本与是否保留。
func (c *collector) scrubSample(s string, max int) (string, bool) {
	if s == "" {
		return "", true
	}
	cleaned, _ := payload.ScrubText(s, c.ps)
	if max > 0 && len(cleaned) > max {
		cleaned = truncateUTF8Bytes(cleaned, max)
		c.stats.Truncated++
	}
	if hits := payload.SelfScan(cleaned); len(hits) > 0 {
		c.stats.SelfScan++
		return "", false
	}
	return cleaned, true
}

// truncateUTF8Bytes 按 UTF-8 边界截断到 max 字节。
func truncateUTF8Bytes(s string, max int) string {
	if len(s) <= max {
		return s
	}
	b := []byte(s[:max])
	for len(b) > 0 && b[len(b)-1]&0xC0 == 0x80 {
		b = b[:len(b)-1]
	}
	return string(b)
}

// textAlert 告警 detail 文本样本（按规则 20 条，总量 400）。
func (c *collector) textAlert(ctx context.Context) ([]payload.AlertText, error) {
	all, err := c.loadAlertRows(ctx, "")
	if err != nil {
		return nil, fmt.Errorf("告警文本查询失败: %w", err)
	}
	groups := map[string][]alertRow{}
	totals := map[string]int64{}
	for _, a := range all {
		k := c.normalizeRuleID(a.ruleID)
		groups[k] = append(groups[k], a)
		totals[k]++
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := []payload.AlertText{}
	for _, k := range keys {
		rs := groups[k]
		sort.Slice(rs, func(i, j int) bool { return md5Hex(rs[i].id) < md5Hex(rs[j].id) })
		n := len(rs)
		if n > payload.SampleCap {
			c.stats.Capped += n - payload.SampleCap
			n = payload.SampleCap
		}
		for _, a := range rs[:n] {
			cleaned, ok := c.scrubSample(a.detail, 512)
			if !ok {
				continue
			}
			out = append(out, payload.AlertText{Day: c.dayStr, RuleID: k, Severity: a.severity, DetailScrubbed: cleaned})
			if len(out) >= payload.TextTotalCap {
				return out, nil
			}
		}
	}
	return out, nil
}

// textVerdict 研判文本样本（按模型 20 条，总量 400）。
func (c *collector) textVerdict(ctx context.Context) ([]payload.VerdictText, error) {
	type vrow struct {
		id, model, verdict, title, summary, changeSummary, accuracyKind string
		killChain                                                       []string
	}
	rows := []vrow{}
	err := c.rows(ctx, `SELECT i.id::text, coalesce(i.ai_verdict->>'model',''), coalesce(i.ai_verdict->>'verdict',''),
 coalesce(i.title,''), coalesce(i.ai_verdict->>'summary',''),
 coalesce(i.ai_verdict->'kill_chain','[]'::jsonb)::text,
 coalesce(r.change_summary,''), coalesce(i.status,''), coalesce(i.resolved_by,'')
FROM incidents i
LEFT JOIN LATERAL (
 SELECT change_summary FROM verdict_revisions v
 WHERE v.incident_id = i.id ORDER BY v.revision_no DESC LIMIT 1
) r ON true
WHERE i.ai_verdict IS NOT NULL AND i.ai_verdict->>'verdict' IN ('malicious','suspicious','benign')
  AND coalesce(i.triaged_at, i.created_at) >= $1 AND coalesce(i.triaged_at, i.created_at) < $2`, []any{c.from, c.to}, func(r *sql.Rows) error {
		var v vrow
		var killJSON string
		if err := r.Scan(&v.id, &v.model, &v.verdict, &v.title, &v.summary, &killJSON, &v.changeSummary, &v.accuracyKind, &v.accuracyKind); err != nil {
			return err
		}
		v.killChain = decodeStringList(killJSON)
		rows = append(rows, v)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("研判文本查询失败: %w", err)
	}
	// 重新取 status/resolved_by 计算 accuracyKind（上面占位扫描了两遍，改用单独查询字段）
	_ = rows
	// 简化：重新查询带 status/resolved_by
	type vrow2 struct {
		id, model, verdict, title, summary, killJSON, changeSummary, status, resolvedBy string
	}
	rows2 := []vrow2{}
	err = c.rows(ctx, `SELECT i.id::text, coalesce(i.ai_verdict->>'model',''), coalesce(i.ai_verdict->>'verdict',''),
 coalesce(i.title,''), coalesce(i.ai_verdict->>'summary',''),
 coalesce(i.ai_verdict->'kill_chain','[]'::jsonb)::text,
 coalesce(r.change_summary,''), coalesce(i.status,''), coalesce(i.resolved_by,'')
FROM incidents i
LEFT JOIN LATERAL (
 SELECT change_summary FROM verdict_revisions v
 WHERE v.incident_id = i.id ORDER BY v.revision_no DESC LIMIT 1
) r ON true
WHERE i.ai_verdict IS NOT NULL AND i.ai_verdict->>'verdict' IN ('malicious','suspicious','benign')
  AND coalesce(i.triaged_at, i.created_at) >= $1 AND coalesce(i.triaged_at, i.created_at) < $2`, []any{c.from, c.to}, func(r *sql.Rows) error {
		var v vrow2
		if err := r.Scan(&v.id, &v.model, &v.verdict, &v.title, &v.summary, &v.killJSON, &v.changeSummary, &v.status, &v.resolvedBy); err != nil {
			return err
		}
		rows2 = append(rows2, v)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("研判文本查询失败: %w", err)
	}
	groups := map[string][]vrow2{}
	for _, v := range rows2 {
		groups[v.model] = append(groups[v.model], v)
	}
	models := make([]string, 0, len(groups))
	for m := range groups {
		models = append(models, m)
	}
	sort.Strings(models)
	out := []payload.VerdictText{}
	for _, m := range models {
		rs := groups[m]
		sort.Slice(rs, func(i, j int) bool { return md5Hex(rs[i].id) < md5Hex(rs[j].id) })
		n := len(rs)
		if n > payload.SampleCap {
			c.stats.Capped += n - payload.SampleCap
			n = payload.SampleCap
		}
		for _, v := range rs[:n] {
			title, ok1 := c.scrubSample(v.title, 200)
			summary, ok2 := c.scrubSample(v.summary, 800)
			change, ok3 := c.scrubSample(v.changeSummary, 800)
			if !ok1 || !ok2 || !ok3 {
				continue
			}
			kill := []string{}
			killOK := true
			for i, step := range decodeStringList(v.killJSON) {
				if i >= 5 {
					break
				}
				cleaned, ok := c.scrubSample(step, 160)
				if !ok {
					killOK = false
					break
				}
				kill = append(kill, cleaned)
			}
			if !killOK {
				continue
			}
			out = append(out, payload.VerdictText{
				Day: c.dayStr, Verdict: normalizeVerdict(v.verdict), Model: m,
				TitleScrubbed: title, SummaryScrubbed: summary, KillChainScrubbed: kill,
				ChangeSummaryScrubbed: change,
				AccuracyKind:          accuracyKindOf(v.verdict, v.status, v.resolvedBy),
			})
			if len(out) >= payload.TextTotalCap {
				return out, nil
			}
		}
	}
	return out, nil
}

// accuracyKindOf 由结案状态推导准确率归类：missed（AI 判良性但人判属实）/ false_alarm（AI 判告警但人判误报）。
func accuracyKindOf(verdict, status, resolvedBy string) string {
	manual := resolvedBy != "" && resolvedBy != "system"
	if !manual {
		return ""
	}
	if verdict == "benign" && status == "closed" {
		return "missed"
	}
	if verdict != "benign" && status == "false_positive" {
		return "false_alarm"
	}
	return ""
}

// textCommand 指令文本样本（按 kind 20 条，总量 400）。
func (c *collector) textCommand(ctx context.Context) ([]payload.CommandText, error) {
	type crow struct {
		id, kind, issuedBy, status, cmd, stdout, stderr string
		exitCode                                        sql.NullInt64
		truncated                                       bool
	}
	rows := []crow{}
	err := c.rows(ctx, `SELECT id::text, coalesce(kind,''), coalesce(issued_by,''), coalesce(status,''),
 exit_code, coalesce(cmd,''), coalesce(stdout,''), coalesce(stderr,''), coalesce(truncated,false)
FROM commands WHERE created_at >= $1 AND created_at < $2`, []any{c.from, c.to}, func(r *sql.Rows) error {
		var v crow
		if err := r.Scan(&v.id, &v.kind, &v.issuedBy, &v.status, &v.exitCode, &v.cmd, &v.stdout, &v.stderr, &v.truncated); err != nil {
			return err
		}
		rows = append(rows, v)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("指令文本查询失败: %w", err)
	}
	groups := map[string][]crow{}
	for _, v := range rows {
		k := normalizeCommandKind(v.kind)
		groups[k] = append(groups[k], v)
	}
	kinds := make([]string, 0, len(groups))
	for k := range groups {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	out := []payload.CommandText{}
	for _, k := range kinds {
		rs := groups[k]
		sort.Slice(rs, func(i, j int) bool { return md5Hex(rs[i].id) < md5Hex(rs[j].id) })
		n := len(rs)
		if n > payload.SampleCap {
			c.stats.Capped += n - payload.SampleCap
			n = payload.SampleCap
		}
		for _, v := range rs[:n] {
			cmd, ok1 := c.scrubSample(v.cmd, 512)
			stdout, ok2 := c.scrubSample(v.stdout, 512)
			stderr, ok3 := c.scrubSample(v.stderr, 512)
			if !ok1 || !ok2 || !ok3 {
				continue
			}
			out = append(out, payload.CommandText{
				Day: c.dayStr, Kind: k, Status: commandStatus(v.status),
				ExitCodeBucket: exitCodeBucket(v.exitCode),
				CmdScrubbed:    cmd, StdoutScrubbed: stdout, StderrScrubbed: stderr,
				Truncated: v.truncated,
			})
			if len(out) >= payload.TextTotalCap {
				return out, nil
			}
		}
	}
	return out, nil
}

// textEventRaw 原始事件 raw（11 类各 20 条，按类白名单裁剪后清洗）。
func (c *collector) textEventRaw(ctx context.Context) ([]payload.EventRaw, error) {
	out := []payload.EventRaw{}
	for _, uid := range allClassUIDs {
		type erow struct {
			id     string
			source string
			raw    string
		}
		rows := []erow{}
		err := c.rows(ctx, `SELECT id::text, coalesce(source,''), coalesce(raw::text,'{}')
FROM events WHERE ts >= $1 AND ts < $2 AND class_uid = $3
ORDER BY md5(id::text) LIMIT $4`, []any{c.from, c.to, uid, payload.SampleCap}, func(r *sql.Rows) error {
			var v erow
			if err := r.Scan(&v.id, &v.source, &v.raw); err != nil {
				return err
			}
			rows = append(rows, v)
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("eventRaw 查询失败（class_uid=%d）: %w", uid, err)
		}
		for _, v := range rows {
			trimmed := trimEventRaw(uid, decodeRaw([]byte(v.raw)), c.ps)
			if trimmed == nil {
				continue
			}
			rawJSON, err := json.Marshal(trimmed)
			if err != nil {
				continue
			}
			cleaned, ok := c.scrubSample(string(rawJSON), 4096)
			if !ok {
				continue
			}
			out = append(out, payload.EventRaw{Day: c.dayStr, ClassUID: uid, Source: v.source, RawScrubbed: cleaned})
			if len(out) >= payload.TextTotalCap {
				return out, nil
			}
		}
	}
	return out, nil
}

// trimEventRaw 按 class_uid 白名单裁剪 raw，并对字符串值清洗/假名化。
func trimEventRaw(classUID int, raw map[string]any, ps *payload.Pseudonymizer) map[string]any {
	if raw == nil {
		return nil
	}
	out := map[string]any{}
	switch classUID {
	case 1001:
		copyKey(out, raw, "activity_id")
		if file := asMap(raw["file"]); file != nil {
			out["file"] = pick(file, "path")
		}
		if proc := asMap(raw["process"]); proc != nil {
			out["process"] = pick(proc, "name")
		}
		if container := asMap(raw["container"]); container != nil {
			out["container"] = pick(container, "runtime", "name")
		}
		if task := asMap(raw["task"]); task != nil {
			out["task"] = pick(task, "actions")
		}
		if wmi := asMap(raw["wmi"]); wmi != nil {
			out["wmi"] = pick(wmi, "Class", "Name")
		}
	case 1005:
		copyKey(out, raw, "activity_id")
		if module := asMap(raw["module"]); module != nil {
			if file := asMap(module["file"]); file != nil {
				out["module"] = map[string]any{"file": pick(file, "path", "name")}
			}
		}
	case 1007:
		copyKey(out, raw, "activity_id", "duration_ms", "message_number", "message_total", "script_path", "periodic")
		if proc := asMap(raw["process"]); proc != nil {
			np := pick(proc, "pid", "name", "cmd_line", "exit_code", "created_time")
			if file := asMap(proc["file"]); file != nil {
				np["file"] = pick(file, "path", "sha256")
			}
			if parent := asMap(proc["parent_process"]); parent != nil {
				pp := pick(parent, "pid", "name", "cmd_line")
				if pfile := asMap(parent["file"]); pfile != nil {
					pp["file"] = pick(pfile, "path")
				}
				np["parent_process"] = pp
			}
			out["process"] = np
		}
		if container := asMap(raw["container"]); container != nil {
			out["container"] = pick(container, "runtime", "uid", "name", "healthcheck")
		}
		if ls := asMap(raw["login_session"]); ls != nil {
			out["login_session"] = pick(ls, "user", "src_ip", "src_port", "auth_method", "key_type", "key_fp")
		}
		if pc := asMap(raw["platform_command"]); pc != nil {
			out["platform_command"] = pick(pc, "uid")
		}
		if task := asMap(raw["task"]); task != nil {
			out["task"] = pick(task, "actions")
		}
	case 2004:
		copyKey(out, raw, "activity_id")
		if md := asMap(raw["metadata"]); md != nil {
			out["metadata"] = pick(md, "product", "observer", "suricata_scope")
		}
		if se := asMap(raw["src_endpoint"]); se != nil {
			out["src_endpoint"] = pick(se, "ip", "port")
		}
		if de := asMap(raw["dst_endpoint"]); de != nil {
			out["dst_endpoint"] = pick(de, "ip", "port")
		}
		if sur := asMap(raw["suricata"]); sur != nil {
			ns := pick(sur, "event_type", "timestamp", "proto", "flow_id", "app_proto")
			if alert := asMap(sur["alert"]); alert != nil {
				ns["alert"] = pick(alert, "gid", "signature_id", "rev", "severity", "signature")
			}
			out["suricata"] = ns
		}
	case 3002:
		copyKey(out, raw, "activity_id", "event_id", "log_name", "status_id", "status_code", "status_detail",
			"service", "session", "process_name", "group_name", "log_cleared", "policy_category", "policy_subcategory", "policy_changes")
		if user := asMap(raw["user"]); user != nil {
			out["user"] = pick(user, "name", "uid", "domain")
		}
		if se := asMap(raw["src_endpoint"]); se != nil {
			out["src_endpoint"] = pick(se, "ip", "port")
		}
		if de := asMap(raw["dst_endpoint"]); de != nil {
			out["dst_endpoint"] = pick(de, "ip", "port")
		}
		if ls := asMap(raw["login_session"]); ls != nil {
			out["login_session"] = pick(ls, "user", "src_ip", "auth_method", "key_type", "key_fp")
		}
		copyKey(out, raw, "actor_user", "target_domain", "target_server")
	case 4001:
		copyKey(out, raw, "activity_id", "duration_ms")
		if ci := asMap(raw["connection_info"]); ci != nil {
			out["connection_info"] = pick(ci, "direction", "protocol_name", "protocol_num", "tcp_flags")
		}
		if se := asMap(raw["src_endpoint"]); se != nil {
			out["src_endpoint"] = pick(se, "ip", "port")
		}
		if de := asMap(raw["dst_endpoint"]); de != nil {
			out["dst_endpoint"] = pick(de, "ip", "port", "hostname")
		}
		if proc := asMap(raw["process"]); proc != nil {
			np := pick(proc, "pid", "name")
			if file := asMap(proc["file"]); file != nil {
				np["file"] = pick(file, "path")
			}
			out["process"] = np
		}
		if container := asMap(raw["container"]); container != nil {
			out["container"] = pick(container, "runtime", "uid", "name")
		}
		if pc := asMap(raw["platform_command"]); pc != nil {
			out["platform_command"] = pick(pc, "uid")
		}
		if tr := asMap(raw["traffic"]); tr != nil {
			out["traffic"] = pick(tr, "packets", "bytes", "packets_in", "bytes_in", "packets_out", "bytes_out")
		}
		if tls := asMap(raw["tls"]); tls != nil {
			nt := pick(tls, "sni", "version", "alpn", "ja3_hash", "ja3s_hash", "handshake_only")
			if cert := asMap(tls["cert"]); cert != nil {
				nt["cert"] = pick(cert, "subject", "issuer", "self_signed")
			}
			out["tls"] = nt
		}
		if hr := asMap(raw["http_request"]); hr != nil {
			out["http_request"] = pick(hr, "hostname", "url", "user_agent")
		}
		if md := asMap(raw["metadata"]); md != nil {
			out["metadata"] = pick(md, "product", "observer", "suricata_scope")
		}
	case 4003:
		copyKey(out, raw, "activity_id")
		if query := asMap(raw["query"]); query != nil {
			out["query"] = pick(query, "hostname", "type", "rcode_id")
		}
		if ans := asList(raw["answers"]); ans != nil {
			trimmed := make([]any, 0, len(ans))
			for i, item := range ans {
				if i >= 20 {
					break
				}
				if m := asMap(item); m != nil {
					trimmed = append(trimmed, pick(m, "type", "ip", "rdata", "ttl"))
				}
			}
			out["answers"] = trimmed
		}
		if se := asMap(raw["src_endpoint"]); se != nil {
			out["src_endpoint"] = pick(se, "ip", "port")
		}
		if de := asMap(raw["dst_endpoint"]); de != nil {
			out["dst_endpoint"] = pick(de, "ip", "port")
		}
		if proc := asMap(raw["process"]); proc != nil {
			np := pick(proc, "pid", "name")
			if file := asMap(proc["file"]); file != nil {
				np["file"] = pick(file, "path")
			}
			out["process"] = np
		}
		if container := asMap(raw["container"]); container != nil {
			out["container"] = pick(container, "runtime", "uid", "name")
		}
		if req := asMap(raw["requester"]); req != nil {
			out["requester"] = pick(req, "ip")
		}
	case 5001:
		copyKey(out, raw, "activity_id")
		if dev := asMap(raw["device"]); dev != nil {
			nd := pick(dev, "os")
			if listen := asList(dev["listening"]); listen != nil {
				trimmed := make([]any, 0, len(listen))
				for i, item := range listen {
					if i >= 50 {
						break
					}
					if m := asMap(item); m != nil {
						nm := pick(m, "proto", "addr", "port")
						if proc := asMap(m["process"]); proc != nil {
							np := pick(proc, "pid", "name")
							if file := asMap(proc["file"]); file != nil {
								np["file"] = pick(file, "path")
							}
							nm["process"] = np
						}
						trimmed = append(trimmed, nm)
					}
				}
				nd["listening"] = trimmed
			}
			if cloud := asMap(dev["cloud"]); cloud != nil {
				nd["cloud"] = pick(cloud, "provider", "region", "instance_id", "public_ip")
			}
			if la := asMap(dev["local_accounts"]); la != nil {
				nla := pick(la, "version", "source", "state")
				if items := asList(la["items"]); items != nil {
					trimmed := make([]any, 0, len(items))
					for i, item := range items {
						if i >= 50 {
							break
						}
						if m := asMap(item); m != nil {
							trimmed = append(trimmed, pick(m, "name", "uid", "gid", "shell"))
						}
					}
					nla["items"] = trimmed
				}
				nd["local_accounts"] = nla
			}
			if cts := asList(dev["containers"]); cts != nil {
				trimmed := make([]any, 0, len(cts))
				for i, item := range cts {
					if i >= 50 {
						break
					}
					if m := asMap(item); m != nil {
						trimmed = append(trimmed, pick(m, "runtime", "uid", "name"))
					}
				}
				nd["containers"] = trimmed
			}
			out["device"] = nd
		}
	case 5020:
		copyKey(out, raw, "activity_id", "manager")
		if osMap := asMap(raw["os"]); osMap != nil {
			out["os"] = pick(osMap, "id", "version_id")
		}
		if pkgs := asList(raw["packages"]); pkgs != nil {
			trimmed := make([]any, 0, 50)
			for i, item := range pkgs {
				if i >= 50 {
					break
				}
				switch p := item.(type) {
				case []any:
					row := make([]any, 0, len(p))
					for j, cell := range p {
						if j >= 4 {
							break
						}
						row = append(row, cell)
					}
					trimmed = append(trimmed, row)
				case map[string]any:
					trimmed = append(trimmed, pick(p, "name", "version", "source", "sourceVersion"))
				}
			}
			// 包名视为公开软件标识：清洗保留并小写
			for _, item := range trimmed {
				switch p := item.(type) {
				case []any:
					if len(p) > 0 {
						if s, ok := p[0].(string); ok {
							p[0] = strings.ToLower(strings.TrimSpace(s))
						}
					}
				case map[string]any:
					if s, ok := p["name"].(string); ok {
						p["name"] = strings.ToLower(strings.TrimSpace(s))
					}
				}
			}
			out["packages"] = trimmed
		}
	case 201002:
		copyKey(out, raw, "activity_id")
		if rk := asMap(raw["reg_key"]); rk != nil {
			out["reg_key"] = pick(rk, "path")
		}
		if rv := asMap(raw["reg_value"]); rv != nil {
			out["reg_value"] = pick(rv, "data", "prev_data", "changed")
		}
		if user := asMap(raw["user"]); user != nil {
			out["user"] = pick(user, "uid", "name")
		}
	case 100001:
		copyKey(out, raw, "activity_id", "severity_id", "message", "facility")
		if md := asMap(raw["metadata"]); md != nil {
			out["metadata"] = pick(md, "product", "log_name")
		}
		if actor := asMap(raw["actor"]); actor != nil {
			if proc := asMap(actor["process"]); proc != nil {
				out["actor"] = map[string]any{"process": pick(proc, "pid")}
			}
		}
		if dev := asMap(raw["device"]); dev != nil {
			out["device"] = pick(dev, "hostname")
		}
		if se := asMap(raw["src_endpoint"]); se != nil {
			out["src_endpoint"] = pick(se, "ip")
		}
		if au := asMap(raw["audit"]); au != nil {
			out["audit"] = pick(au, "type", "arch", "syscall", "success", "pid", "ppid", "uid", "gid", "exe", "comm", "key", "res")
		}
	}
	if len(out) == 0 {
		return nil
	}
	scrubValueTree(out, ps)
	applyFieldTokens(classUID, out, ps)
	return out
}

// applyFieldTokens 按 §4.10 对指定字段做结构化假名化（裸用户名/主机名/哈希等文本规则认不出的值）。
func applyFieldTokens(classUID int, out map[string]any, ps *payload.Pseudonymizer) {
	tok := func(m map[string]any, key string, fn func(string) string) {
		if m == nil {
			return
		}
		if s, ok := m[key].(string); ok && s != "" {
			m[key] = fn(s)
		}
	}
	ipFn := func(s string) string { return ps.IP(s) }
	hostFn := func(s string) string { return ps.Host(s) }
	userFn := func(s string) string { return ps.User(s) }
	domainFn := func(s string) string { return ps.Domain(s) }
	sidFn := func(s string) string { return ps.SID(s) }
	hashFn := func(s string) string { return ps.Hash(s) }
	keyfpFn := func(s string) string { return ps.KeyFP(s) }

	switch classUID {
	case 1007:
		if proc := asMap(out["process"]); proc != nil {
			if file := asMap(proc["file"]); file != nil {
				tok(file, "sha256", hashFn)
			}
		}
		if ls := asMap(out["login_session"]); ls != nil {
			tok(ls, "user", userFn)
			tok(ls, "src_ip", ipFn)
			tok(ls, "key_fp", keyfpFn)
		}
	case 2004:
		tok(asMap(out["src_endpoint"]), "ip", ipFn)
		tok(asMap(out["dst_endpoint"]), "ip", ipFn)
	case 3002:
		if user := asMap(out["user"]); user != nil {
			tok(user, "name", userFn)
			tok(user, "uid", sidFn)
			tok(user, "domain", domainFn)
		}
		tok(asMap(out["src_endpoint"]), "ip", ipFn)
		tok(asMap(out["dst_endpoint"]), "ip", ipFn)
		if ls := asMap(out["login_session"]); ls != nil {
			tok(ls, "user", userFn)
			tok(ls, "src_ip", ipFn)
			tok(ls, "key_fp", keyfpFn)
		}
		if s, ok := out["actor_user"].(string); ok {
			out["actor_user"] = userFn(s)
		}
		if s, ok := out["target_domain"].(string); ok {
			out["target_domain"] = domainFn(s)
		}
	case 4001:
		tok(asMap(out["src_endpoint"]), "ip", ipFn)
		de := asMap(out["dst_endpoint"])
		tok(de, "ip", ipFn)
		tok(de, "hostname", hostFn)
		if tls := asMap(out["tls"]); tls != nil {
			tok(tls, "sni", hostFn)
			tok(tls, "ja3_hash", hashFn)
			tok(tls, "ja3s_hash", hashFn)
		}
		if hr := asMap(out["http_request"]); hr != nil {
			tok(hr, "hostname", hostFn)
		}
	case 4003:
		tok(asMap(out["query"]), "hostname", hostFn)
		if ans := asList(out["answers"]); ans != nil {
			for _, item := range ans {
				m := asMap(item)
				tok(m, "ip", ipFn)
				tok(m, "rdata", hostFn)
			}
		}
		tok(asMap(out["src_endpoint"]), "ip", ipFn)
		tok(asMap(out["dst_endpoint"]), "ip", ipFn)
		tok(asMap(out["requester"]), "ip", ipFn)
	case 5001:
		if dev := asMap(out["device"]); dev != nil {
			if listen := asList(dev["listening"]); listen != nil {
				for _, item := range listen {
					tok(asMap(item), "addr", ipFn)
				}
			}
			if cloud := asMap(dev["cloud"]); cloud != nil {
				tok(cloud, "instance_id", hostFn)
				tok(cloud, "public_ip", ipFn)
			}
			if la := asMap(dev["local_accounts"]); la != nil {
				if items := asList(la["items"]); items != nil {
					for _, item := range items {
						tok(asMap(item), "name", userFn)
					}
				}
			}
		}
	case 201002:
		if user := asMap(out["user"]); user != nil {
			tok(user, "uid", sidFn)
			tok(user, "name", userFn)
		}
	case 100001:
		tok(asMap(out["device"]), "hostname", hostFn)
		tok(asMap(out["src_endpoint"]), "ip", ipFn)
	}
}

// pick 从 map 里挑出白名单键（值为 nil 也保留键，若原 map 有该键）。
func pick(m map[string]any, keys ...string) map[string]any {
	out := map[string]any{}
	for _, k := range keys {
		if v, ok := m[k]; ok {
			out[k] = v
		}
	}
	return out
}

func copyKey(dst, src map[string]any, keys ...string) {
	for _, k := range keys {
		if v, ok := src[k]; ok {
			dst[k] = v
		}
	}
}

// scrubValueTree 递归清洗白名单树中的字符串值（清洗后再截断，路径等假名由 ScrubText 处理）。
func scrubValueTree(v any, ps *payload.Pseudonymizer) {
	// 由调用方直接使用包级 ScrubText（此处无假名器时用 nil 退化盐）
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			if s, ok := val.(string); ok {
				cleaned, _ := payload.ScrubText(s, ps)
				t[k] = truncateUTF8Bytes(cleaned, 512)
			} else {
				scrubValueTree(val, ps)
			}
		}
	case []any:
		for i, val := range t {
			if s, ok := val.(string); ok {
				cleaned, _ := payload.ScrubText(s, ps)
				t[i] = truncateUTF8Bytes(cleaned, 512)
			} else {
				scrubValueTree(val, ps)
			}
		}
	}
}

// textFinding 待办文本样本（按 status 20 条，总量 400）。
func (c *collector) textFinding(ctx context.Context) ([]payload.FindingText, error) {
	type frow struct {
		id, status, severity, title, detail string
	}
	rows := []frow{}
	err := c.rows(ctx, `SELECT id::text, coalesce(status,''), coalesce(severity,''), coalesce(title,''), coalesce(detail,'')
FROM findings
WHERE coalesce(resolved_at, last_seen, first_seen) >= $1 AND coalesce(resolved_at, last_seen, first_seen) < $2`, []any{c.from, c.to}, func(r *sql.Rows) error {
		var v frow
		if err := r.Scan(&v.id, &v.status, &v.severity, &v.title, &v.detail); err != nil {
			return err
		}
		rows = append(rows, v)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("待办文本查询失败: %w", err)
	}
	groups := map[string][]frow{}
	for _, v := range rows {
		s := normalizeFindingStatus(v.status)
		groups[s] = append(groups[s], v)
	}
	statuses := make([]string, 0, len(groups))
	for s := range groups {
		statuses = append(statuses, s)
	}
	sort.Strings(statuses)
	out := []payload.FindingText{}
	for _, s := range statuses {
		rs := groups[s]
		sort.Slice(rs, func(i, j int) bool { return md5Hex(rs[i].id) < md5Hex(rs[j].id) })
		n := len(rs)
		if n > payload.SampleCap {
			c.stats.Capped += n - payload.SampleCap
			n = payload.SampleCap
		}
		for _, v := range rs[:n] {
			title, ok1 := c.scrubSample(v.title, 200)
			detail, ok2 := c.scrubSample(v.detail, 512)
			if !ok1 || !ok2 {
				continue
			}
			out = append(out, payload.FindingText{
				Day: c.dayStr, Status: s, Severity: normalizeFindingSeverity(v.severity),
				TitleScrubbed: title, DetailScrubbed: detail,
			})
			if len(out) >= payload.TextTotalCap {
				return out, nil
			}
		}
	}
	return out, nil
}

// textSuppression 抑制文本样本（按规则 20 条，总量 400）。
func (c *collector) textSuppression(ctx context.Context) ([]payload.SuppressionText, error) {
	type srow struct {
		id, rule, status, reason string
	}
	rows := []srow{}
	err := c.rows(ctx, `SELECT id::text, coalesce(rule_id,''), coalesce(status,''), coalesce(reason,'')
FROM suppressions WHERE created_at >= $1 AND created_at < $2`, []any{c.from, c.to}, func(r *sql.Rows) error {
		var v srow
		if err := r.Scan(&v.id, &v.rule, &v.status, &v.reason); err != nil {
			return err
		}
		rows = append(rows, v)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("抑制文本查询失败: %w", err)
	}
	groups := map[string][]srow{}
	for _, v := range rows {
		k := c.normalizeRuleID(v.rule)
		groups[k] = append(groups[k], v)
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := []payload.SuppressionText{}
	for _, k := range keys {
		rs := groups[k]
		sort.Slice(rs, func(i, j int) bool { return md5Hex(rs[i].id) < md5Hex(rs[j].id) })
		n := len(rs)
		if n > payload.SampleCap {
			c.stats.Capped += n - payload.SampleCap
			n = payload.SampleCap
		}
		for _, v := range rs[:n] {
			reason, ok := c.scrubSample(v.reason, 512)
			if !ok {
				continue
			}
			out = append(out, payload.SuppressionText{
				Day: c.dayStr, RuleID: k, Status: normalizeSuppressionStatus(v.status), ReasonScrubbed: reason,
			})
			if len(out) >= payload.TextTotalCap {
				return out, nil
			}
		}
	}
	return out, nil
}

// textQuestion 待答问题文本样本（按 kind 20 条，总量 400）。
func (c *collector) textQuestion(ctx context.Context) ([]payload.QuestionText, error) {
	type qrow struct {
		id, kind, subjectKind, subject, status, answer string
	}
	rows := []qrow{}
	err := c.rows(ctx, `SELECT id::text, coalesce(kind,''), coalesce(subject_kind,''), coalesce(subject,''),
 coalesce(status,''), coalesce(answer::text,'')
FROM questions WHERE created_at >= $1 AND created_at < $2`, []any{c.from, c.to}, func(r *sql.Rows) error {
		var v qrow
		if err := r.Scan(&v.id, &v.kind, &v.subjectKind, &v.subject, &v.status, &v.answer); err != nil {
			return err
		}
		rows = append(rows, v)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("问题文本查询失败: %w", err)
	}
	groups := map[string][]qrow{}
	for _, v := range rows {
		k := normalizeQuestionKind(v.kind)
		groups[k] = append(groups[k], v)
	}
	kinds := make([]string, 0, len(groups))
	for k := range groups {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	out := []payload.QuestionText{}
	for _, k := range kinds {
		rs := groups[k]
		sort.Slice(rs, func(i, j int) bool { return md5Hex(rs[i].id) < md5Hex(rs[j].id) })
		n := len(rs)
		if n > payload.SampleCap {
			c.stats.Capped += n - payload.SampleCap
			n = payload.SampleCap
		}
		for _, v := range rs[:n] {
			choice, content := questionAnswerFields(v.answer)
			subj, ok1 := c.scrubSample(v.subject, 512)
			cont, ok2 := c.scrubSample(content, 512)
			if !ok1 || !ok2 {
				continue
			}
			out = append(out, payload.QuestionText{
				Day: c.dayStr, Kind: k, SubjectKind: normalizeQuestionSubject(v.subjectKind),
				Choice: normalizeQuestionChoice(choice), SubjectScrubbed: subj, ContentScrubbed: cont,
			})
			if len(out) >= payload.TextTotalCap {
				return out, nil
			}
		}
	}
	return out, nil
}

// questionAnswerFields 从 answer JSON 解析 choice 与 content（兼容旧格式）。
func questionAnswerFields(raw string) (choice, content string) {
	if raw == "" {
		return "", ""
	}
	var m map[string]any
	if json.Unmarshal([]byte(raw), &m) != nil {
		return "", raw
	}
	choice = asString(m["choice"])
	content = asString(m["content"])
	if content == "" {
		content = asString(m["holder"])
	}
	return choice, content
}

// ---------- 辅助解析 ----------

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func asList(v any) []any {
	if l, ok := v.([]any); ok {
		return l
	}
	return nil
}

func asString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	default:
		return ""
	}
}

func asInt(v any) int {
	switch t := v.(type) {
	case float64:
		return int(t)
	case int:
		return t
	case int64:
		return int(t)
	case json.Number:
		n, _ := t.Int64()
		return int(n)
	case string:
		n, _ := strconv.Atoi(t)
		return n
	default:
		return 0
	}
}

func asBool(v any) bool {
	b, _ := v.(bool)
	return b
}
