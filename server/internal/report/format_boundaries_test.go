package report

import (
	"strings"
	"testing"
)

func TestReportFormatBoundaries(t *testing.T) {
	const body = "## 结论\n正常\n## 需要人处理\n无\n## 未验证\n无"
	t.Run("unicode_header_limits", func(t *testing.T) {
		title, summary := strings.Repeat("站", MaxTitle), strings.Repeat("🟢", MaxSummary)
		gotTitle, gotSummary, gotBody, err := Normalize(title, summary, body)
		if err != nil || gotTitle != title || gotSummary != summary || gotBody != body {
			t.Fatalf("字符数刚好达到上限的报告未完整保留: %v", err)
		}
	})
	t.Run("body_byte_limit", func(t *testing.T) {
		const limit = 256 << 10
		full := body + strings.Repeat("a", limit-len(body))
		if _, _, got, err := Normalize("巡检", "正常", full); err != nil || got != full {
			t.Fatalf("正文达到上限时导入失败: %v", err)
		}
		if _, _, _, err := Normalize("巡检", "正常", full+"字"); err == nil {
			t.Fatal("接受了超长正文")
		}
	})
	t.Run("nested_heading_cannot_supply_required_section", func(t *testing.T) {
		if _, _, _, err := Normalize("巡检", "正常", strings.Replace(body, "## 未验证", "### 未验证", 1)); err == nil {
			t.Fatal("三级标题被计作必需的二级章节")
		}
	})
	t.Run("internal_carriage_return_in_summary", func(t *testing.T) {
		if _, _, _, err := Normalize("巡检", "正常\r待核对", body); err == nil {
			t.Fatal("接受了含回车的摘要")
		}
	})
	t.Run("preserves_internal_title", func(t *testing.T) {
		withTitle := body + "\n# 附录\n原文"
		_, _, got, err := Normalize("巡检", "正常", "# 巡检\n"+withTitle)
		if err != nil || got != withTitle {
			t.Fatalf("正文内的标题未保留: %q %v", got, err)
		}
	})
}

func TestReportFoldLayout(t *testing.T) {
	for _, tc := range []struct{ name, body, top, fold string }{
		{"preface_before_evidence", "摘要前言\n## 证据\n记录", "摘要前言", "## 证据\n记录"},
		{"returns_to_action_after_evidence", "## 证据\n样本\n## 需要人处理\n确认", "## 需要人处理\n确认", "## 证据\n样本"},
		{"nested_heading_stays_with_evidence", "## 证据\n### 结论\n记录", "", "## 证据\n### 结论\n记录"},
		{"preserves_order_across_groups", "## 推断\n一\n## 结论\n二\n## 未验证\n三\n## 已执行的操作\n四", "## 结论\n二\n\n## 已执行的操作\n四", "## 推断\n一\n\n## 未验证\n三"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			top, fold := SplitFold(tc.body)
			if top != tc.top || fold != tc.fold {
				t.Fatalf("首屏 %q，折叠区 %q", top, fold)
			}
		})
	}
	t.Run("standalone_html_omits_empty_evidence_panel", func(t *testing.T) {
		out, err := HTML(Page{Title: "巡检", Markdown: "## 结论\n无需处理"})
		if err != nil || strings.Contains(string(out), "<details") || !strings.Contains(string(out), "<p>无需处理</p>") {
			t.Fatalf("仅含结论的页面渲染有误，错误 %v", err)
		}
	})
}
