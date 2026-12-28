package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"unicode/utf8"

	"openxdr/server/ent"
	entcontainment "openxdr/server/ent/containment"
	"openxdr/server/internal/audit"
	"openxdr/server/internal/auth"
	"openxdr/server/internal/response"
)

// uninstallAgent 卸载主机上的 agent：资产所在组的 admin，必须写原因。
// 平台记着生效中的处置就拒绝：卸载等于悄悄撤掉它们，下线时平台还会把它们记成已解除；
// 平台不知道的（手动下发的封锁、隔离的文件等）由 agent 按本机状态再查一遍。
// 下发即返回，agent 回执成功后由 Hub.Uninstalled 自动下线，不触发篡改告警
func uninstallAgent(db *ent.Client, hub *response.Hub) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a, ok := getByPath(w, r, "id", "asset", db.Asset.Get)
		if !ok || !assetInScope(w, r, db, a.ID, "admin") {
			return
		}
		var body struct {
			Reason string `json:"reason"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body) != nil {
			http.Error(w, "请求无效", http.StatusBadRequest)
			return
		}
		reason := strings.TrimSpace(body.Reason)
		if reason == "" || utf8.RuneCountInString(reason) > 500 {
			http.Error(w, "请填写卸载原因（最多 500 字）", http.StatusBadRequest)
			return
		}
		if a.RetiredAt != nil || a.AgentID == nil {
			http.Error(w, "这台主机已下线或没有 agent", http.StatusConflict)
			return
		}
		inEffect, err := db.Containment.Query().Where(entcontainment.AssetIDEQ(a.ID), entcontainment.ExecutorIDIsNil(), // WAF 上的封锁不靠这台主机的 agent 解除
			entcontainment.StateIn(entcontainment.StatePending, entcontainment.StateActive)).Exist(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if inEffect {
			http.Error(w, "这台主机还有生效中的处置，先在自主响应里解除再卸载", http.StatusConflict)
			return
		}
		// 下发人记登录用户名：回执成功后下线记在他名下，与手动下线一致
		cmd, err := hub.Issue(r.Context(), response.Request{AssetID: a.ID, Kind: "uninstall_agent", IssuedBy: auth.From(r.Context()).Username})
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		audit.Log(r.Context(), db, r, "agent_uninstall_requested", a.ID.String(), a.Hostname+" "+reason+"（指令 "+cmd.ID.String()+"）")
		writeJSONStatus(w, http.StatusAccepted, map[string]any{"commandId": cmd.ID, "status": cmd.Status})
	}
}
