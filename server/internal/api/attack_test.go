package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"openxdr/server/internal/sigma"
)

func TestAttackCoverageTracksEnabledRules(t *testing.T) {
	tagged := func(id string, class int) *sigma.Rule {
		return &sigma.Rule{ID: id, ClassUID: class, Tactics: []string{"execution"}, Techniques: []string{"T1059"}}
	}
	signal := tagged("signal", 1007)
	signal.Signal = true
	rules := &sigma.Overlay{Base: &metadataCatalog{entries: []*sigma.Rule{
		tagged("process", 1007), tagged("unsupported", 999999), signal, {ID: "untagged"},
	}}}
	mux := http.NewServeMux()
	mapAttack(mux, rules)
	for _, tt := range []struct {
		name                    string
		disabled                []string
		count, untagged, noData int
		hasData                 bool
	}{
		{"只剩缺数据源的规则", []string{"process", "untagged"}, 1, 0, 1, false},
		{"只剩有数据源的规则", []string{"unsupported"}, 1, 1, 0, true},
		{"停用全部独立告警规则", []string{"process", "unsupported", "untagged"}, 0, 0, 0, false},
		{"重新启用", nil, 2, 1, 1, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rules.SetDisabled(tt.disabled)
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/attack", nil))
			var cov attackCoverage
			if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &cov) != nil {
				t.Fatalf("读取矩阵: %d %s", w.Code, w.Body)
			}
			if cov.Untagged != tt.untagged || cov.NoDataSource != tt.noData {
				t.Errorf("无标签、无数据源计数 = %d、%d，期望 %d、%d", cov.Untagged, cov.NoDataSource, tt.untagged, tt.noData)
			}
			for _, col := range cov.Tactics {
				if col.Tactic != "execution" {
					continue
				}
				if col.Rules != tt.count {
					t.Errorf("execution 规则数 = %d，期望 %d", col.Rules, tt.count)
				}
				var want []techniqueCell
				if tt.count > 0 {
					want = []techniqueCell{{ID: "T1059", Rules: tt.count, HasData: tt.hasData}}
				}
				if !slices.Equal(col.Techniques, want) {
					t.Errorf("技术覆盖 = %+v，期望 %+v", col.Techniques, want)
				}
				return
			}
			t.Fatal("缺少 execution 战术列")
		})
	}
}
