package api

import (
	"encoding/json"
	"net/http"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/internal/audit"
)

// agentConfig 采集配置。字段少而具体——配置项每多一个，
// 就多一种"线上行为与代码不符"的可能，只放真正需要按机器调的东西。
type agentConfig struct {
	// 覆盖内置的敏感目录清单，为空表示用 agent 默认（Linux inotify）
	FileWatchDirs []string `json:"fileWatchDirs,omitempty"`
	// 采集开关，缺省全开。裸机排查噪声时按需关
	CollectFiles *bool `json:"collectFiles,omitempty"`
	CollectAuth  *bool `json:"collectAuth,omitempty"`
	// 可选 Sysmon 事件，缺省关闭，需安装新版 Agent 和 Sysmon。
	CollectSysmon  *bool `json:"collectSysmon,omitempty"`
	CollectPersist *bool `json:"collectPersist,omitempty"`
	CollectNetwork *bool `json:"collectNetwork,omitempty"`
	// 监听端口与云环境清单，资产图谱与攻击面的数据来源
	CollectInventory *bool `json:"collectInventory,omitempty"`
	// 周期行为折叠：同一父进程反复执行同一条命令改为按 10 分钟汇总，缺省开
	CollapsePeriodic *bool `json:"collapsePeriodic,omitempty"`
	// 主机资源指标（磁盘、内存、CPU、负载），缺省关闭；开启需要配套的新版 server
	CollectResources *bool `json:"collectResources,omitempty"`
}

func mapAgentConfig(api *http.ServeMux, db *ent.Client) {
	api.HandleFunc("GET /api/assets/{id}/config", func(w http.ResponseWriter, r *http.Request) {
		id, err := uuid.Parse(r.PathValue("id"))
		if err != nil {
			http.Error(w, "无效的 asset id", http.StatusBadRequest)
			return
		}
		if !assetInScope(w, r, db, id, "viewer") {
			return
		}
		a, err := db.Asset.Get(r.Context(), id)
		if ent.IsNotFound(err) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if len(a.Config) == 0 {
			writeJSON(w, agentConfig{})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(a.Config)
	})

	api.HandleFunc("PUT /api/assets/{id}/config", func(w http.ResponseWriter, r *http.Request) {
		id, err := uuid.Parse(r.PathValue("id"))
		if err != nil {
			http.Error(w, "无效的 asset id", http.StatusBadRequest)
			return
		}
		if !assetInScope(w, r, db, id, "analyst") {
			return
		}
		// 先解成结构体再存回去：拒绝无法识别的配置，
		// 免得 agent 拿到一份自己看不懂的 JSON 却无从报错
		var cfg agentConfig
		if json.NewDecoder(r.Body).Decode(&cfg) != nil {
			http.Error(w, "请求体不是合法配置 JSON", http.StatusBadRequest)
			return
		}
		normalized, err := json.Marshal(cfg)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		update := db.Asset.UpdateOneID(id).SetConfig(normalized)
		// 关掉资源采集就清掉旧样本，免得控制台和集成接口一直挂着一份过期数据
		if cfg.CollectResources == nil || !*cfg.CollectResources {
			update.ClearResources()
		}
		err = update.Exec(r.Context())
		if ent.IsNotFound(err) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		audit.Log(r.Context(), db, r, "agent_config_set", id.String(), string(normalized))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(normalized)
	})
}
