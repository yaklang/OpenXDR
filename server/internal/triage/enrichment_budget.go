package triage

import (
	"fmt"
	"log/slog"
	"strings"
	"sync"
)

// 深度增强的核查预算。SDK 的硬上限一撞就整轮作废，查到的全部丢掉：宿主按软预算停止查询、要求提交，
// 硬上限（见 buildEnrichmentProfileSpec）只兜底，差额留给任务看板、委派、超预算的并行批次与提交被打回重来。
const (
	enrichmentQueryBudget = 20
	enrichmentRoundBudget = 8
)

const budgetSpentNote = "核查预算已用完：请立即单独调用 submit_turn_output 提交，只写已查实的内容，没查到的范围在 summary_addendum 里写明未查完。"

// turnBudget 只约束 conversationID 这一个对话；委派的子专家有自己的限额。
type turnBudget struct {
	conversationID string
	// rounds 该对话至今的模型调用次数（含发起本次工具调用的这一次）
	rounds func() int

	mu      sync.Mutex
	used    int
	refused int
	spent   bool
}

// take 为一次查询扣预算，返回附在回执上的余量；ok 为 false 表示预算已用完，不得执行。
func (b *turnBudget) take(conversationID string) (note map[string]any, ok bool) {
	if b == nil || conversationID != b.conversationID {
		return nil, true
	}
	rounds := b.rounds()
	b.mu.Lock()
	defer b.mu.Unlock()
	ok = b.used < enrichmentQueryBudget && rounds <= enrichmentRoundBudget
	if ok {
		b.used++
	} else {
		b.refused++
	}
	queries, left := enrichmentQueryBudget-b.used, max(enrichmentRoundBudget-rounds, 0)
	note = map[string]any{"remaining_queries": queries, "remaining_rounds": left}
	if queries == 0 || left == 0 {
		b.spent = true
		note["note"] = budgetSpentNote
	}
	return note, ok
}

// state 预算是否用完、已查询与未执行的次数。
func (b *turnBudget) state() (spent bool, used, refused int) {
	if b == nil {
		return false, 0, 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.spent, b.used, b.refused
}

// refusedQueryResult 预算用完后的回执：不进证据台账、不给 evidence_id，免得被当成查过且没有命中。
func refusedQueryResult(note map[string]any) map[string]any {
	return map[string]any{
		"status":   "not_executed",
		"coverage": "unknown",
		"error":    "本次没有查询，不代表没有命中。" + budgetSpentNote,
		"budget":   note,
	}
}

var verdictRisk = map[string]int{"benign": 1, "suspicious": 2, "malicious": 3}

// enforceEnrichmentBudget 预算用完的核查由服务端标明没查完，不靠模型自述；没查完不足以把结论往轻里改，撤销这类改判。
func enforceEnrichmentBudget(out map[string]any, budget *turnBudget, baseVerdict string) map[string]any {
	spent, used, refused := budget.state()
	if !spent {
		return out
	}
	marked := make(map[string]any, len(out)+1)
	for k, v := range out {
		marked[k] = v
	}
	marked["budget"] = map[string]any{"exhausted": true, "queries": used, "refused": refused}
	note := fmt.Sprintf("核查预算用完，本次未查完（已查询 %d 次，另有 %d 次未执行）：没有提到的范围不代表没有问题", used, refused)
	revised := strVal(out["revised_verdict"])
	if changed, _ := out["verdict_changed"].(bool); changed && verdictRisk[revised] < verdictRisk[baseVerdict] {
		marked["verdict_changed"] = false
		delete(marked, "revised_confidence")
		note += fmt.Sprintf("；增强改判 %s 因此不采纳，保留原结论", revised)
	}
	marked["summary_addendum"] = strings.TrimSpace(strVal(out["summary_addendum"])) + "\n[" + note + "]"
	slog.Info("深度增强预算用完，按未查完收尾", "queries", used, "refused", refused)
	return marked
}
