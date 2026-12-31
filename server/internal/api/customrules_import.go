package api

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"openxdr/server/ent"
	entcustomrule "openxdr/server/ent/customrule"
	"openxdr/server/internal/audit"
	"openxdr/server/internal/auth"
	"openxdr/server/internal/containment"
	"openxdr/server/internal/customrule"
	"openxdr/server/internal/sigma"
)

const (
	maxImportUploadBytes  = 32 << 20 // 32 MiB 上传上限
	maxImportUnzipBytes   = 64 << 20 // 64 MiB 解压总字节上限（防 zip bomb）
	maxImportRuleBytes    = 64 << 10 // 单条规则文件上限
	maxImportDocs         = 5000     // 单次最多处理规则数
	maxImportZipEntries   = 20000    // 压缩包条目总数上限（防海量条目耗 CPU）
	maxImportErrorDetails = 200      // 返回的失败明细上限
	maxImportGroupSources = 20       // 每个不兼容原因组最多附带的示例路径数
	importBulkChunk       = 200
)

var yamlDocSep = regexp.MustCompile(`(?m)^---\s*$`)

type importIssue struct {
	Source string `json:"source"`
	Reason string `json:"reason"`
}

type importReasonGroup struct {
	Reason  string   `json:"reason"`
	Count   int      `json:"count"`
	Sources []string `json:"sources,omitempty"`
}

type importResult struct {
	Imported           int                 `json:"imported"`
	Skipped            int                 `json:"skipped"`
	Unsupported        int                 `json:"unsupported,omitempty"`
	Failed             int                 `json:"failed"`
	Enabled            bool                `json:"enabled"`
	UnsupportedReasons []importReasonGroup `json:"unsupportedReasons,omitempty"`
	Errors             []importIssue       `json:"errors,omitempty"`
}

type ruleDoc struct {
	source  string
	content string
}

// importCustomRules 批量导入自定义 Sigma 规则：支持 .zip 压缩包与多选 .yml/.yaml，
// 全部入库后只触发一次重载，避免导大规则包时逐条重编译。
func importCustomRules(db *ent.Client, rules *sigma.Overlay, loader *customrule.Loader) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxImportUploadBytes)
		if err := r.ParseMultipartForm(8 << 20); err != nil {
			http.Error(w, "上传文件无效或超过 32 MiB 上限", http.StatusBadRequest)
			return
		}
		defer func() { _ = r.MultipartForm.RemoveAll() }()

		files := r.MultipartForm.File["file"]
		if len(files) == 0 {
			files = r.MultipartForm.File["files"]
		}
		if len(files) == 0 {
			http.Error(w, "请选择 .zip 或 .yml/.yaml 文件", http.StatusBadRequest)
			return
		}
		enabled := r.FormValue("enabled") == "true"

		var docs []ruleDoc
		var issues []importIssue
		failed := 0
		recordFail := func(source, reason string) {
			failed++
			if len(issues) < maxImportErrorDetails {
				issues = append(issues, importIssue{Source: source, Reason: reason})
			}
		}

		var totalUnzipped int64
		for _, fh := range files {
			f, err := fh.Open()
			if err != nil {
				recordFail(fh.Filename, "无法读取上传文件")
				continue
			}
			ext := strings.ToLower(path.Ext(fh.Filename))
			if ext == ".zip" {
				raw, err := io.ReadAll(io.LimitReader(f, maxImportUploadBytes+1))
				_ = f.Close()
				if err != nil || len(raw) > maxImportUploadBytes {
					recordFail(fh.Filename, "压缩包过大或读取失败")
					continue
				}
				err = readZipRuleDocs(raw, &docs, &totalUnzipped, recordFail)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
			} else if isYAMLFile(fh.Filename) {
				raw, err := io.ReadAll(io.LimitReader(f, maxImportRuleBytes+1))
				_ = f.Close()
				if err != nil || len(raw) > maxImportRuleBytes {
					recordFail(fh.Filename, "单个 YAML 文件超过 64 KiB 上限")
					continue
				}
				appendSplitDocs(fh.Filename, string(raw), &docs)
			} else {
				_ = f.Close()
				recordFail(fh.Filename, "仅支持 .zip、.yml 或 .yaml 文件")
			}
			if len(docs) > maxImportDocs {
				http.Error(w, fmt.Sprintf("单次最多导入 %d 条规则，请拆分后导入", maxImportDocs), http.StatusBadRequest)
				return
			}
		}

		existingIDs, err := db.CustomRule.Query().IDs(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		existing := make(map[string]bool, len(existingIDs))
		for _, id := range existingIDs {
			existing[id] = true
		}
		builtin := make(map[string]bool)
		for _, br := range rules.Base.Rules() {
			builtin[br.ID] = true
		}

		type pendingRule struct {
			id      string
			content string
		}
		var toInsert []pendingRule
		seen := make(map[string]bool)
		skipped := 0
		unsupported := 0
		unsupportedByReason := make(map[string]*importReasonGroup)

		for _, doc := range docs {
			rule, err := rules.CheckCustom([]byte(doc.content))
			if err != nil {
				if isDuplicateBuiltinErr(err, builtin, doc.content) {
					skipped++
					continue
				}
				if reason, ok := sigma.UnsupportedReason(err); ok {
					unsupported++
					g := unsupportedByReason[reason]
					if g == nil {
						g = &importReasonGroup{Reason: reason}
						unsupportedByReason[reason] = g
					}
					g.Count++
					if len(g.Sources) < maxImportGroupSources {
						g.Sources = append(g.Sources, doc.source)
					}
					continue
				}
				recordFail(doc.source, err.Error())
				continue
			}
			if existing[rule.ID] || seen[rule.ID] {
				skipped++
				continue
			}
			seen[rule.ID] = true
			toInsert = append(toInsert, pendingRule{id: rule.ID, content: doc.content})
		}

		unsupportedReasons := make([]importReasonGroup, 0, len(unsupportedByReason))
		for _, g := range unsupportedByReason {
			unsupportedReasons = append(unsupportedReasons, *g)
		}
		sort.Slice(unsupportedReasons, func(i, j int) bool {
			if unsupportedReasons[i].Count != unsupportedReasons[j].Count {
				return unsupportedReasons[i].Count > unsupportedReasons[j].Count
			}
			return unsupportedReasons[i].Reason < unsupportedReasons[j].Reason
		})
		// 原因里带规则原文（数据源名等），组数和失败明细一样封顶，总数仍看 unsupported
		unsupportedReasons = unsupportedReasons[:min(len(unsupportedReasons), maxImportErrorDetails)]

		actor := auth.From(r.Context()).Username
		// 整批一个事务：中途失败（比如两人同时导入同一个包撞了主键）不留下半批没有审计的规则
		tx, err := db.Tx(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		defer tx.Rollback()
		for i := 0; i < len(toInsert); i += importBulkChunk {
			end := min(i+importBulkChunk, len(toInsert))
			builders := make([]*ent.CustomRuleCreate, 0, end-i)
			for _, item := range toInsert[i:end] {
				builders = append(builders, tx.CustomRule.Create().
					SetID(item.id).
					SetContent(item.content).
					SetEnabled(enabled).
					SetCreatedBy(actor).
					SetUpdatedBy(actor))
			}
			if err := tx.CustomRule.CreateBulk(builders...).Exec(r.Context()); err != nil {
				if ent.IsConstraintError(err) {
					http.Error(w, "有规则刚被别人导入，这一批没有写入，请重试", http.StatusConflict)
					return
				}
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
		}
		if len(toInsert) > 0 {
			detail, _ := json.Marshal(map[string]any{"imported": len(toInsert), "skipped": skipped, "unsupported": unsupported, "failed": failed, "enabled": enabled})
			if err := audit.Checked(r.Context(), tx.AuditLog.Create(), audit.Actor(r.Context()), audit.RemoteAddr(r), "custom_rule_imported", fmt.Sprintf("%d", len(toInsert)), string(detail)); err != nil {
				http.Error(w, "规则变更审计失败，未提交", http.StatusInternalServerError)
				return
			}
		}
		if err := tx.Commit(); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		if len(toInsert) > 0 {
			if enabled {
				reloadCustomRules(r, loader)
			}
		}

		writeJSON(w, importResult{
			Imported:           len(toInsert),
			Skipped:            skipped,
			Unsupported:        unsupported,
			Failed:             failed,
			Enabled:            enabled,
			UnsupportedReasons: unsupportedReasons,
			Errors:             issues,
		})
	}
}

func isYAMLFile(name string) bool {
	ext := strings.ToLower(path.Ext(name))
	return ext == ".yml" || ext == ".yaml"
}

func isDuplicateBuiltinErr(err error, builtin map[string]bool, content string) bool {
	if err == nil || len(builtin) == 0 {
		return false
	}
	return strings.Contains(err.Error(), "id 与内置规则")
}

func readZipRuleDocs(raw []byte, docs *[]ruleDoc, totalUnzipped *int64, recordFail func(source, reason string)) error {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return errors.New("无法解析 zip 压缩包")
	}
	if len(zr.File) > maxImportZipEntries {
		return fmt.Errorf("压缩包条目数超过 %d 上限，请拆分后导入", maxImportZipEntries)
	}
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		clean := path.Clean(strings.ReplaceAll(f.Name, "\\", "/"))
		base := path.Base(clean)
		if strings.HasPrefix(clean, "__MACOSX/") || strings.Contains(clean, "/__MACOSX/") || strings.HasPrefix(base, ".") {
			continue
		}
		if !isYAMLFile(base) {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			recordFail(clean, "无法读取压缩包内文件")
			continue
		}
		data, err := io.ReadAll(io.LimitReader(rc, maxImportRuleBytes+1))
		_ = rc.Close()
		*totalUnzipped += int64(len(data))
		if *totalUnzipped > maxImportUnzipBytes {
			return errors.New("压缩包解压内容超过 64 MiB 上限")
		}
		if err != nil {
			recordFail(clean, "读取失败")
			continue
		}
		if len(data) > maxImportRuleBytes {
			recordFail(clean, "单文件超过 64 KiB 上限")
			continue
		}
		appendSplitDocs(clean, string(data), docs)
		if len(*docs) > maxImportDocs {
			return fmt.Errorf("单次最多导入 %d 条规则，请拆分后导入", maxImportDocs)
		}
	}
	return nil
}

func appendSplitDocs(source, text string, out *[]ruleDoc) {
	parts := yamlDocSep.Split(text, -1)
	var nonEmpty []string
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			nonEmpty = append(nonEmpty, s+"\n")
		}
	}
	for i, doc := range nonEmpty {
		label := source
		if len(nonEmpty) > 1 {
			label = fmt.Sprintf("%s #%d", source, i+1)
		}
		*out = append(*out, ruleDoc{source: label, content: doc})
	}
}

// batchCustomRules 批量启用 / 禁用 / 删除自定义规则，一次写库一次重载。
func batchCustomRules(db *ent.Client, loader *customrule.Loader) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Action string   `json:"action"`
			IDs    []string `json:"ids"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&body) != nil {
			http.Error(w, "请求无效", http.StatusBadRequest)
			return
		}
		if len(body.IDs) == 0 || len(body.IDs) > 2000 {
			http.Error(w, "ids 数量须在 1 到 2000 之间", http.StatusBadRequest)
			return
		}
		actor := auth.From(r.Context()).Username
		tx, err := db.Tx(r.Context())
		if err != nil {
			http.Error(w, "开启规则事务失败", 500)
			return
		}
		defer tx.Rollback()
		var affected int
		switch body.Action {
		case "enable", "disable":
			enabled := body.Action == "enable"
			affected, err = tx.CustomRule.Update().
				Where(entcustomrule.IDIn(body.IDs...)).
				SetEnabled(enabled).
				SetUpdatedBy(actor).
				Save(r.Context())
		case "delete":
			affected, err = tx.CustomRule.Delete().
				Where(entcustomrule.IDIn(body.IDs...)).
				Exec(r.Context())
		default:
			http.Error(w, "action 必须是 enable / disable / delete", http.StatusBadRequest)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		// 删掉的行查不回来，审计里留下这次点名的规则 ID
		detail, _ := json.Marshal(map[string]any{"action": body.Action, "requested": len(body.IDs), "affected": affected, "ids": body.IDs})
		if err := audit.Checked(r.Context(), tx.AuditLog.Create(), audit.Actor(r.Context()), audit.RemoteAddr(r), "custom_rule_batch", body.Action, string(detail)); err != nil {
			http.Error(w, "规则变更审计失败，未提交", 500)
			return
		}
		if err := tx.Commit(); err != nil {
			http.Error(w, "规则变更提交失败", 500)
			return
		}
		reloadCustomRules(r, loader)
		writeJSON(w, map[string]int{"affected": affected})
	}
}

// agentTamperRules agent 防篡改规则（rules/lnx_openxdr_agent_*.yml、win_openxdr_agent_task_stop.yml）：
// 停掉、卸载 agent 或改写它的启动项。关掉它们等于让摘除采集端这件事不出声
var agentTamperRules = []string{
	"1787180e-6c0f-4f1e-89b2-90223f824b32",
	"f0d3255f-a1d2-498b-b3df-f51f3805c7d3",
	"74a1ae5d-771a-422c-b390-cdf80f574e11",
	"23bf8ab4-6a3f-4690-a83a-4973de68beec",
}

// ruleLocked 内置规则不能单独开关的原因；空表示可以
func ruleLocked(rule *sigma.Rule) string {
	switch {
	case rule.Signal || rule.Kind != "":
		return "信号规则与跨事件时序规则不支持单独开关"
	case slices.Contains(containment.SignalRules(), rule.ID):
		return "自主响应快路径依赖这条规则，不能禁用"
	case slices.Contains(agentTamperRules, rule.ID):
		return "agent 防篡改规则不能禁用"
	}
	return ""
}

// RuleToggle PUT /api/rules/{id}/enabled 统一开关单条规则（同时支持内置规则与自定义规则）。
func RuleToggle(db *ent.Client, rules *sigma.Overlay, loader *customrule.Loader) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if id == "" {
			http.Error(w, "缺少规则 id", http.StatusBadRequest)
			return
		}
		var body struct {
			Enabled bool `json:"enabled"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body) != nil {
			http.Error(w, "请求无效", http.StatusBadRequest)
			return
		}
		actor := auth.From(r.Context()).Username

		// 自定义规则：直接改 custom_rules.enabled
		if exists, err := db.CustomRule.Query().Where(entcustomrule.IDEQ(id)).Exist(r.Context()); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		} else if exists {
			detail, _ := json.Marshal(map[string]any{"enabled": body.Enabled, "custom": true})
			if err := mutateRule(r, db, "rule_toggled", id, string(detail), func(ctx context.Context, client *ent.Client) error {
				return client.CustomRule.UpdateOneID(id).SetEnabled(body.Enabled).SetUpdatedBy(actor).Exec(ctx)
			}); err != nil {
				customRuleError(w, err)
				return
			}
			reloadCustomRules(r, loader)
			writeJSON(w, map[string]any{"id": id, "enabled": body.Enabled})
			return
		}

		// 内置规则：检查是否存在且允许开关
		var target *sigma.Rule
		for _, br := range rules.Base.Rules() {
			if br.ID == id {
				target = br
				break
			}
		}
		if target == nil {
			http.Error(w, "规则不存在", http.StatusNotFound)
			return
		}
		if why := ruleLocked(target); why != "" {
			http.Error(w, why, http.StatusBadRequest)
			return
		}

		detail, _ := json.Marshal(map[string]any{"title": target.Title, "enabled": body.Enabled, "custom": false})
		if err := customrule.SetDisabledAudited(r.Context(), db, id, !body.Enabled, func(ctx context.Context, client *ent.Client) error {
			return audit.Checked(ctx, client.AuditLog.Create(), audit.Actor(ctx), audit.RemoteAddr(r), "rule_toggled", id, string(detail))
		}); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		reloadCustomRules(r, loader)
		writeJSON(w, map[string]any{"id": id, "enabled": body.Enabled})
	}
}
