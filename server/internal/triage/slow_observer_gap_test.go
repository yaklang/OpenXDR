package triage

import (
	"testing"

	"github.com/google/uuid"
)

func TestSpecialistBackfillOnlyNewUnseenTurns(t *testing.T) {
	finding := func(scope string) map[string]any {
		return map[string]any{"scope": scope, "summary": scope + " 已核实", "risk_signal": "benign"}
	}
	prior := []childTurn{
		{convID: "c-old", turnID: "t-old", turn: map[string]any{"status": "completed", "output": finding("上次研判")}},
	}
	st := newSpecialistTurns(prior)

	// 断流前经事件采集到的子专家轮次。
	if !st.claim("c-a", "t-a") {
		t.Fatal("首次采集应放行")
	}
	if st.claim("c-a", "t-a") {
		t.Fatal("同一子专家轮次不应重复采集")
	}

	now := append(prior,
		childTurn{convID: "c-a", turnID: "t-a", turn: map[string]any{"status": "completed", "output": finding("主机 A")}},
		childTurn{convID: "c-b", turnID: "t-b", turn: map[string]any{"status": "completed", "output": finding("主机 B")}},
		childTurn{convID: "c-c", turnID: "t-c", turn: map[string]any{"status": "running"}},
		childTurn{convID: "c-d", turnID: "t-d", turn: map[string]any{"status": "failed"}},
	)
	got := st.collect(now)
	if len(got) != 1 || got[0].ConversationID != "c-b" || got[0].Scope != "主机 B" {
		t.Fatalf("只应补录断流窗口内新完成且未采集的子专家结论，实际 %+v", got)
	}

	// 补录过的轮次随后在新流上收到 turn_completed 也不得重复记录；运行中的轮次完成后仍可采集。
	if st.claim("c-b", "t-b") {
		t.Fatal("已补录的子专家轮次不应再经事件重复记录")
	}
	if !st.claim("c-c", "t-c") {
		t.Fatal("补录时尚未完成的子专家轮次之后应能经事件采集")
	}
	if again := st.collect(now); len(again) != 0 {
		t.Fatalf("重复对账不应重复补录，实际 %+v", again)
	}
}

func TestSpecialistBackfillSkippedWithoutBaseline(t *testing.T) {
	st := captureSpecialistTurns(nil)
	if st.ready {
		t.Fatal("基线采集失败时不应标记就绪")
	}
	if got := st.backfill(nil, uuid.New()); got != nil {
		t.Fatalf("缺少基线时不得补录（无法区分历史与本次），实际 %+v", got)
	}
	if !st.claim("c-a", "t-a") {
		t.Fatal("缺少基线时事件采集仍应照常工作")
	}
}
