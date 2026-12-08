package triage

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/google/uuid"

	"openxdr/server/ent"
)

const ruleInternalLateralSpray = "xdr:internal-lateral-spray"

// triageSessionPrefix 返回指定 incident 对应的 Solaris 会话 ID 前缀，用于清理已淘汰的旧证据版本会话。
func triageSessionPrefix(incidentID uuid.UUID) string {
	return "triage-" + incidentID.String() + "-"
}

// triageSessionID 按 (incident_id, evidence_key) 派生确定性 Solaris 会话 ID。
// 新证据并入导致 evidence_key 变化时，切换至全新会话以消除旧结论锚定（自我强化）；
// 同一 evidence_key 内的跟进（如 autonomy_followup）则可复用同一会话前缀。
func triageSessionID(incidentID uuid.UUID, evidenceKey string) string {
	sum := sha256.Sum256([]byte(evidenceKey))
	return triageSessionPrefix(incidentID) + hex.EncodeToString(sum[:6])
}

// isCompositeIncident 确定性判断当前安全事件是否为多主机/横向移动/多容器复合事件。
// 仅复合事件启用 Solaris 按需子专家并行委派（xdr-triage-composite -> xdr-triage-specialist），
// 单机普通事件走零委派开销的单协调者画像（xdr-triage-investigator）。
func isCompositeIncident(inc *ent.Incident, alerts []*ent.Alert) bool {
	assets := make(map[string]struct{})
	if inc != nil && len(inc.Graph) > 0 {
		var g struct {
			Nodes []struct {
				ID   string `json:"id"`
				Type string `json:"type"`
			} `json:"nodes"`
			Edges []struct {
				Rel string `json:"rel"`
			} `json:"edges"`
		}
		if json.Unmarshal(inc.Graph, &g) == nil {
			for _, edge := range g.Edges {
				if edge.Rel == "lateral" {
					return true
				}
			}
			for _, node := range g.Nodes {
				if node.Type == "asset" && node.ID != "" {
					assets[node.ID] = struct{}{}
				}
			}
		}
	}

	containers := make(map[string]struct{})
	for _, a := range alerts {
		if a == nil {
			continue
		}
		if a.RuleID == ruleInternalLateralSpray {
			return true
		}
		if a.AssetID != nil && *a.AssetID != uuid.Nil {
			assets["asset:"+a.AssetID.String()] = struct{}{}
		}
		if ck := eventContainerIdentity(a.Edges.Event); ck != "" {
			containers[ck] = struct{}{}
		}
	}
	return len(assets) >= 2 || len(containers) >= 2
}

func eventContainerIdentity(ev *ent.Event) string {
	if ev == nil || len(ev.Raw) == 0 {
		return ""
	}
	var raw struct {
		Container struct {
			UID  string `json:"uid"`
			Name string `json:"name"`
		} `json:"container"`
	}
	if json.Unmarshal(ev.Raw, &raw) != nil {
		return ""
	}
	key := strings.TrimSpace(raw.Container.UID)
	if key == "" {
		key = strings.TrimSpace(raw.Container.Name)
	}
	if key == "" {
		return ""
	}
	if ev.AssetID != nil && *ev.AssetID != uuid.Nil {
		return ev.AssetID.String() + ":" + key
	}
	return key
}
