package integration

import (
	"net/http"
	"time"

	"openxdr/server/ent/avrule"
)

// maxAVRulesTotalBytes 平台规则总内容上限（4 MiB），与 avscanner 的拉取/内存预算对齐；
// 超过时明确拒绝而不是下发一份扫描节点会拒收或截断的清单。
const maxAVRulesTotalBytes = 4 << 20

// avRules 下发给扫描节点的全局启用规则清单（不按组过滤）；需要 av:write scope。
func (s *Service) avRules(w http.ResponseWriter, r *http.Request) {
	rows, err := s.DB.AVRule.Query().
		Where(avrule.Enabled(true)).
		Order(avrule.ByEngine(), avrule.ByName()).
		All(r.Context())
	if err != nil {
		Error(w, 503, "unavailable", "读取 AV 规则失败")
		return
	}
	type ruleRow struct {
		Engine    string    `json:"engine"`
		Name      string    `json:"name"`
		Version   int       `json:"version"`
		SHA256    string    `json:"sha256"`
		Content   string    `json:"content"`
		UpdatedAt time.Time `json:"updatedAt"`
	}
	out := make([]ruleRow, len(rows))
	total := 0
	for i, row := range rows {
		total += len(row.Content)
		if total > maxAVRulesTotalBytes {
			Error(w, http.StatusServiceUnavailable, "unavailable", "启用的 AV 规则总大小超过 4 MiB，请精简规则")
			return
		}
		out[i] = ruleRow{Engine: string(row.Engine), Name: row.Name, Version: row.Version, SHA256: row.Sha256, Content: row.Content, UpdatedAt: row.UpdatedAt}
	}
	JSON(w, http.StatusOK, map[string]any{"rules": out, "generatedAt": time.Now().UTC()})
}
