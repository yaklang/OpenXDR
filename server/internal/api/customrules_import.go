package api

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"regexp"
	"strings"

	"openxdr/server/ent"
	entcustomrule "openxdr/server/ent/customrule"
	"openxdr/server/internal/audit"
	"openxdr/server/internal/auth"
	"openxdr/server/internal/customrule"
	"openxdr/server/internal/sigma"
)

const (
	maxImportUploadBytes  = 32 << 20 // 32 MiB 上传上限
	maxImportUnzipBytes   = 64 << 20 // 64 MiB 解压总字节上限（防 zip bomb）
	maxImportRuleBytes    = 64 << 10 // 单条规则文件上限
	maxImportDocs         = 5000     // 单次最多处理规则数
	maxImportErrorDetails = 200      // 返回的失败明细上限
	importBulkChunk       = 200
)

var yamlDocSep = regexp.MustCompile(`(?m)^---\s*$`)

type importIssue struct {
	Source string `json:"source"`
	Reason string `json:"reason"`
}

type importResult struct {
	Imported int           `json:"imported"`
	Skipped  int           `json:"skipped"`
	Failed   int           `json:"failed"`
	Enabled  bool          `json:"enabled"`
	Errors   []importIssue `json:"errors,omitempty"`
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

		for _, doc := range docs {
			rule, err := rules.CheckCustom([]byte(doc.content))
			if err != nil {
				if isDuplicateBuiltinErr(err, builtin, doc.content) {
					skipped++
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

		actor := auth.From(r.Context()).Username
		for i := 0; i < len(toInsert); i += importBulkChunk {
			end := min(i+importBulkChunk, len(toInsert))
			builders := make([]*ent.CustomRuleCreate, 0, end-i)
			for _, item := range toInsert[i:end] {
				builders = append(builders, db.CustomRule.Create().
					SetID(item.id).
					SetContent(item.content).
					SetEnabled(enabled).
					SetCreatedBy(actor).
					SetUpdatedBy(actor))
			}
			if err := db.CustomRule.CreateBulk(builders...).Exec(r.Context()); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
		}

		if len(toInsert) > 0 {
			detail, _ := json.Marshal(map[string]any{
				"imported": len(toInsert), "skipped": skipped, "failed": failed, "enabled": enabled,
			})
			audit.Log(r.Context(), db, r, "custom_rule_imported", fmt.Sprintf("%d", len(toInsert)), string(detail))
			if enabled {
				reloadCustomRules(r, loader)
			}
		}

		writeJSON(w, importResult{
			Imported: len(toInsert),
			Skipped:  skipped,
			Failed:   failed,
			Enabled:  enabled,
			Errors:   issues,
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
		if err != nil {
			recordFail(clean, "读取失败")
			continue
		}
		if len(data) > maxImportRuleBytes {
			recordFail(clean, "单文件超过 64 KiB 上限")
			continue
		}
		*totalUnzipped += int64(len(data))
		if *totalUnzipped > maxImportUnzipBytes {
			return errors.New("压缩包解压内容超过 64 MiB 上限")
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
		var affected int
		var err error
		switch body.Action {
		case "enable", "disable":
			enabled := body.Action == "enable"
			affected, err = db.CustomRule.Update().
				Where(entcustomrule.IDIn(body.IDs...)).
				SetEnabled(enabled).
				SetUpdatedBy(actor).
				Save(r.Context())
		case "delete":
			affected, err = db.CustomRule.Delete().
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
		detail, _ := json.Marshal(map[string]any{"action": body.Action, "requested": len(body.IDs), "affected": affected})
		audit.Log(r.Context(), db, r, "custom_rule_batch", body.Action, string(detail))
		reloadCustomRules(r, loader)
		writeJSON(w, map[string]int{"affected": affected})
	}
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
			if err := db.CustomRule.UpdateOneID(id).SetEnabled(body.Enabled).SetUpdatedBy(actor).Exec(r.Context()); err != nil {
				customRuleError(w, err)
				return
			}
			detail, _ := json.Marshal(map[string]any{"enabled": body.Enabled, "custom": true})
			audit.Log(r.Context(), db, r, "rule_toggled", id, string(detail))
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
		if target.Signal || target.Kind != "" {
			http.Error(w, "信号规则与跨事件时序规则不支持单独开关", http.StatusBadRequest)
			return
		}

		disabled, err := customrule.LoadDisabled(r.Context(), db)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		next := make([]string, 0, len(disabled)+1)
		for _, item := range disabled {
			if item != id {
				next = append(next, item)
			}
		}
		if !body.Enabled {
			next = append(next, id)
		}
		if err := customrule.SaveDisabled(r.Context(), db, next); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		detail, _ := json.Marshal(map[string]any{"title": target.Title, "enabled": body.Enabled, "custom": false})
		audit.Log(r.Context(), db, r, "rule_toggled", id, string(detail))
		reloadCustomRules(r, loader)
		writeJSON(w, map[string]any{"id": id, "enabled": body.Enabled})
	}
}
