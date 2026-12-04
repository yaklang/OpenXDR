package eventai

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"openxdr/server/ent"
)

func TestExplanationBoundaries(t *testing.T) {
	t.Run("clip_unicode_without_splitting_runes", func(t *testing.T) {
		title, summary := strings.Repeat("站", 60), strings.Repeat("🟢", 600)
		out, err := Parse(`{"title":"`+title+`余","summary":"`+summary+`余"}`, nil)
		if err != nil || out.Title != title || out.Summary != summary {
			t.Fatalf("标题或摘要截断错误: %v", err)
		}
	})
	t.Run("point_budget_counts_nonempty_entries", func(t *testing.T) {
		out, err := Parse(`{"summary":"巡检","points":[" ","一","二","\t","三","四","五","六"]}`, nil)
		if err != nil || !slices.Equal(out.Points, []string{"一", "二", "三", "四", "五"}) {
			t.Fatal(out.Points, err)
		}
	})
	t.Run("next_steps_keep_three_in_order", func(t *testing.T) {
		out, err := Parse(`{"title":"巡检","next":[" 一 ","二","三","四"]}`, nil)
		if err != nil || !slices.Equal(out.Next, []string{"一", "二", "三"}) {
			t.Fatal(out.Next, err)
		}
	})
	t.Run("control_only_explanation_rejected", func(t *testing.T) {
		if _, err := Parse(`{"title":"\u0000","summary":"\u0001"}`, nil); err == nil {
			t.Fatal("接受了只有控制字符的解读")
		}
	})
	t.Run("related_budget_counts_only_valid_unique_candidates", func(t *testing.T) {
		g := Group{Relation: "nearby"}
		picks := []Pick{{ID: uuid.New(), Why: "候选范围外"}}
		var want []Pick
		for range 11 {
			id := uuid.New()
			g.Events = append(g.Events, &ent.Event{ID: id})
			p := Pick{ID: id, Why: "相关"}
			picks = append(picks, p, Pick{ID: id, Why: "重复"})
			want = append(want, p)
		}
		raw, err := json.Marshal(Explanation{Title: "巡检", Related: picks})
		if err != nil {
			t.Fatal(err)
		}
		out, err := Parse(string(raw), []Group{g})
		if err != nil || !slices.Equal(out.Related, want[:10]) {
			t.Fatal(out.Related, err)
		}
	})
}
