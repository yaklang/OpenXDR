package triage

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
)

// ControllerQuestionRef 记录研判过程中向自治总控提交或关联的问题编号，随结论返回前端供一键跳转作答。
type ControllerQuestionRef struct {
	Ref         string `json:"ref"`
	ID          string `json:"id"`
	Status      string `json:"status,omitempty"`
	Kind        string `json:"kind"`
	SubjectKind string `json:"subject_kind"`
	Subject     string `json:"subject"`
	Merged      bool   `json:"merged,omitempty"`
}

// SpecialistFinding 记录复合安全事件委派给只读子专家（xdr-triage-specialist）后的调查摘要。
type SpecialistFinding struct {
	ConversationID string   `json:"conversation_id,omitempty"`
	Scope          string   `json:"scope"`
	RiskSignal     string   `json:"risk_signal,omitempty"`
	Summary        string   `json:"summary"`
	EvidenceIDs    []string `json:"evidence_ids,omitempty"`
	Gaps           string   `json:"gaps,omitempty"`
}

// evidenceLedger 线程安全的服务端权威证据台账。
// 在 Solaris 并发工具调度（MaxConcurrentTools: 4）与多专家子对话委派场景下，
// 统一为每一次调查工具返回分配顺序编号（query-1, query-2...），避免在对话历史中途插写
// role="system" 破坏远端前缀 KV 缓存，同时保持与 bindEvidence 一致的严密引用校验。
type evidenceLedger struct {
	mu           sync.Mutex
	entries      []queryEvidence
	factsByID    map[string]map[string]any
	questions    []ControllerQuestionRef
	questionSeen map[string]struct{}
	specialists  []SpecialistFinding
	trafficBytes int // 流量证据已占用的字节，见 traffic.go
	trafficCalls int // 已扣的回查次数，查询前就扣，并发也不会超
}

func newEvidenceLedger() *evidenceLedger {
	return &evidenceLedger{
		factsByID:    make(map[string]map[string]any),
		questionSeen: make(map[string]struct{}),
	}
}

// RestoreFromVerdict 在同一 EvidenceKey 内复用既有 Solaris 会话（如 autonomy_followup）时，
// 从上次落库的 ai_verdict 恢复既有 query_evidence、controller_questions 与 specialist_findings，
// 保证续查工具分配的 query-N 顺延不冲突，且模型仍可引用上轮已查证的证据编号。
func (l *evidenceLedger) RestoreFromVerdict(raw json.RawMessage) {
	if len(raw) == 0 {
		return
	}
	var prev struct {
		QueryEvidence       []queryEvidence         `json:"query_evidence"`
		ControllerQuestions []ControllerQuestionRef `json:"controller_questions"`
		SpecialistFindings  []SpecialistFinding     `json:"specialist_findings"`
	}
	if json.Unmarshal(raw, &prev) != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, qe := range prev.QueryEvidence {
		if qe.ID == "" {
			continue
		}
		if qe.Facts == nil {
			qe.Facts = map[string]any{}
		}
		l.entries = append(l.entries, qe)
		l.factsByID[qe.ID] = qe.Facts
		for _, rec := range qe.Records {
			if rec.ID != "" {
				l.factsByID[rec.ID] = rec.Facts
			}
		}
	}
	for _, q := range prev.ControllerQuestions {
		key := q.Ref
		if key == "" {
			key = q.ID
		}
		if key == "" {
			continue
		}
		if _, exists := l.questionSeen[key]; !exists {
			l.questionSeen[key] = struct{}{}
			l.questions = append(l.questions, q)
		}
	}
	l.specialists = append(l.specialists, prev.SpecialistFindings...)
}

// Record 登记一次工具调用返回，生成不可伪造的 query-N 台账记录。
// 内部经 JSON 往返归一化，确保数值类型为 float64、切片为 []any，与模型提交的 JSON 字段值逐字精确可比。
func (l *evidenceLedger) Record(toolName string, raw map[string]any) queryEvidence {
	norm := normalizeJSONMap(raw)
	if toolName == toolQueryTraffic {
		return l.recordTraffic(norm)
	}
	facts := make(map[string]any)
	for _, field := range evidenceFields {
		if value, ok := norm[field]; ok {
			facts[field] = value
		}
	}
	appendContentCoverage(facts, norm)

	l.mu.Lock()
	defer l.mu.Unlock()
	id := fmt.Sprintf("query-%d", len(l.entries)+1)
	records := recordEvidenceFrom(id, norm)
	qe := queryEvidence{
		ID:      id,
		Tool:    toolName,
		Facts:   facts,
		Records: records,
	}
	l.entries = append(l.entries, qe)
	l.factsByID[id] = facts
	for _, rec := range records {
		l.factsByID[rec.ID] = rec.Facts
	}
	return qe
}

// EmbedIntoToolResult 将本次查询的权威台账编号与可引用元数据内联进 role="tool" 回执，
// 替代历史中途插入 role="system" 的做法，既保护远端前缀缓存又让模型准确引用字段值。
func EmbedIntoToolResult(raw map[string]any, qe queryEvidence) map[string]any {
	out := make(map[string]any, len(raw)+3)
	maps.Copy(out, raw)
	out["evidence_id"] = qe.ID
	if len(qe.Facts) > 0 {
		out["evidence_facts"] = qe.Facts
	}
	if len(qe.Records) > 0 {
		out["evidence_records"] = qe.Records
	}
	return out
}

// RecordQuestion 登记研判期间关联到的自治总控待答/已答问题（按编号去重）。
func (l *evidenceLedger) RecordQuestion(q ControllerQuestionRef) {
	if q.Ref == "" && q.ID == "" {
		return
	}
	key := q.Ref
	if key == "" {
		key = q.ID
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, exists := l.questionSeen[key]; exists {
		return
	}
	l.questionSeen[key] = struct{}{}
	l.questions = append(l.questions, q)
}

// RecordSpecialist 登记委派子专家返回的并行调查结论摘要。
func (l *evidenceLedger) RecordSpecialist(f SpecialistFinding) {
	if strings.TrimSpace(f.Summary) == "" && strings.TrimSpace(f.Scope) == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.specialists = append(l.specialists, f)
}

// Snapshot 返回当前已记录证据台账的浅拷贝快照。
func (l *evidenceLedger) Snapshot() []queryEvidence {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.entries)
}

// Questions 返回已关联的总控问题列表副本。
func (l *evidenceLedger) Questions() []ControllerQuestionRef {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.questions)
}

// Specialists 返回已收集的子专家调查摘要列表副本。
func (l *evidenceLedger) Specialists() []SpecialistFinding {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.specialists)
}

// HasEvidenceID 检查给定 evidence_id（query-N 或 query-N/items-K）是否已登记在台账中。
func (l *evidenceLedger) HasEvidenceID(id string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, ok := l.factsByID[id]
	return ok
}

// ValidIDs 返回排序后的合法台账编号列表（最多 limit 项）。
func (l *evidenceLedger) ValidIDs(limit int) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	ids := make([]string, 0, len(l.factsByID))
	for k := range l.factsByID {
		ids = append(ids, k)
	}
	sort.Strings(ids)
	if limit > 0 && len(ids) > limit {
		ids = ids[:limit]
	}
	return ids
}

// Digest 生成给模型纠正引用时参考的紧凑台账摘要，口径与 ledgerDigest 完全一致。
func (l *evidenceLedger) Digest() string {
	entries := l.Snapshot()
	const maxEntries = 40
	var b strings.Builder
	n := 0
	add := func(id string, facts map[string]any) {
		if n == maxEntries || len(facts) == 0 {
			return
		}
		n++
		fields := make([]string, 0, len(facts))
		for k := range facts {
			fields = append(fields, k)
		}
		sort.Strings(fields)
		b.WriteString("\n- " + id + "：")
		for i, k := range fields {
			if i > 0 {
				b.WriteString("，")
			}
			b.WriteString(k + "=" + shortEvidenceValue(facts[k]))
		}
	}
	for _, q := range entries {
		add(q.ID, q.Facts)
		for _, r := range q.Records {
			add(r.ID, r.Facts)
		}
	}
	if n == 0 {
		return ""
	}
	return "\n可引用的证据台账（只能从这里选编号、字段和值，值照抄）：" + b.String()
}

// BindVerdict 校验模型提交的结构化研判结论，核对每一条 evidence_claims 与 action_codes，
// 并由服务端注入权威 query_evidence、evidence_observations、actions、controller_questions 与 specialist_findings。
func (l *evidenceLedger) BindVerdict(rawOutput any) (map[string]any, error) {
	verdict := normalizeJSONMap(rawOutput)
	if len(verdict) == 0 {
		return nil, errors.New("研判结论必须是 JSON 对象")
	}
	label, _ := verdict["verdict"].(string)
	if !slices.Contains([]string{"malicious", "suspicious", "benign"}, label) {
		return nil, errors.New("verdict 必须为 malicious、suspicious 或 benign")
	}
	conf, ok := verdict["confidence"].(float64)
	if !ok || conf < 0 || conf > 100 {
		return nil, errors.New("confidence 必须为 0 到 100 之间的数字")
	}
	summary, _ := verdict["summary"].(string)
	if strings.TrimSpace(summary) == "" {
		return nil, errors.New("summary 不能为空")
	}
	if _, hasErr := verdict["error"]; hasErr {
		return nil, errors.New("结论对象不得包含 error 字段")
	}
	if rawKC, exists := verdict["kill_chain"]; !exists || rawKC == nil {
		verdict["kill_chain"] = []string{}
	} else if kc, ok := rawKC.([]any); !ok {
		return nil, errors.New("kill_chain 必须是字符串数组")
	} else {
		for _, item := range kc {
			if _, ok := item.(string); !ok {
				return nil, errors.New("kill_chain 元素必须全部是字符串")
			}
		}
	}
	// 与系统提示词保持一致：summary 里写了「需确认来源」时不能判 benign。
	if label == "benign" && strings.Contains(summary, "需确认来源") {
		return nil, errors.New("summary 包含「需确认来源」时 verdict 不能为 benign，请改为 suspicious")
	}

	l.mu.Lock()
	evidence := slices.Clone(l.entries)
	factsByID := make(map[string]map[string]any, len(l.factsByID))
	maps.Copy(factsByID, l.factsByID)
	questions := slices.Clone(l.questions)
	specialists := slices.Clone(l.specialists)
	l.mu.Unlock()

	claims, exists := verdict["evidence_claims"]
	if len(evidence) > 0 {
		entries, ok := claims.([]any)
		if !ok || len(entries) == 0 {
			return nil, fmt.Errorf("已有工具证据时 evidence_claims 必须包含至少一项实际引用%s", l.Digest())
		}
	}
	if exists && claims != nil {
		entries, ok := claims.([]any)
		if !ok {
			return nil, errors.New("evidence_claims 必须是数组")
		}
		for _, entry := range entries {
			claim, ok := entry.(map[string]any)
			if !ok || len(claim) != 3 {
				return nil, errors.New("证据引用仅允许 evidence_id、field、value 三个字段")
			}
			id, _ := claim["evidence_id"].(string)
			field, _ := claim["field"].(string)
			value, fieldExists := factsByID[id][field]
			claimed, supplied := claim["value"]
			matched := fieldExists && supplied && reflect.DeepEqual(value, claimed)
			if !matched {
				reason := ""
				switch {
				case factsByID[id] == nil:
					ids := l.ValidIDs(20)
					reason = fmt.Sprintf("evidence_id 不存在；有效编号（最多 20 项）：%v", ids)
				case !fieldExists:
					fields := make([]string, 0, len(factsByID[id]))
					for key := range factsByID[id] {
						fields = append(fields, key)
					}
					sort.Strings(fields)
					reason = fmt.Sprintf("field 不存在；可用字段：%v", fields)
				default:
					reason = fmt.Sprintf("value 不匹配；台账值=%s", shortEvidenceValue(value))
				}
				return nil, fmt.Errorf("证据引用不存在或与查询元数据不一致: evidence_id=%s field=%s value=%s；%s%s",
					shortEvidenceValue(id), shortEvidenceValue(field), shortEvidenceValue(claimed), reason, l.Digest())
			}
		}
	}

	// 清除模型可能误填的服务端权威保留字段，全部由服务端覆写。
	delete(verdict, "query_evidence")
	delete(verdict, "evidence_observations")
	delete(verdict, "controller_questions")
	delete(verdict, "specialist_findings")

	if err := bindActions(verdict); err != nil {
		return nil, err
	}
	if evidence == nil {
		evidence = []queryEvidence{}
	}
	verdict["query_evidence"] = evidence
	verdict["evidence_observations"] = trafficObservations(evidenceObservations(claims), evidence)
	if len(questions) > 0 {
		verdict["controller_questions"] = questions
	}
	if len(specialists) > 0 {
		verdict["specialist_findings"] = specialists
	}
	return verdict, nil
}

func normalizeJSONMap(v any) map[string]any {
	if v == nil {
		return map[string]any{}
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return map[string]any{"status": "error", "coverage": "unknown"}
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil || out == nil {
		return map[string]any{"status": "error", "coverage": "unknown"}
	}
	return out
}
