package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	entintel "openxdr/server/ent/intel"
	"openxdr/server/internal/audit"
	"openxdr/server/internal/intel"
)

const (
	maxIntelBodyBytes   = 1 << 20
	maxIntelImportBytes = 10 << 20
	intelBatchChunk     = 1000
)

var (
	// RFC 6598 共享地址与 240.0.0.0/4 保留地址不属于 IsPrivate / !IsGlobalUnicast 覆盖范围
	intelCGNAT      = netip.MustParsePrefix("100.64.0.0/10")
	intelReservedV4 = netip.MustParsePrefix("240.0.0.0/4")
)

// validIntelIP 校验并规范化情报 IP：拒绝非法地址及私网、回环、链路本地、CGNAT、保留地址，避免误封内网。
func validIntelIP(raw string) (string, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return "", false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || intelCGNAT.Contains(addr) || intelReservedV4.Contains(addr) {
		return "", false
	}
	return addr.String(), true
}

func validIntelSeverity(s int16) bool { return s >= 1 && s <= 5 }

func decodeIntelBody(w http.ResponseWriter, r *http.Request, limit int64, dst any) error {
	return json.NewDecoder(http.MaxBytesReader(w, r.Body, limit)).Decode(dst)
}

func writeBodyError(w http.ResponseWriter, err error, badMsg string) {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		http.Error(w, "请求体超过大小上限", http.StatusRequestEntityTooLarge)
		return
	}
	http.Error(w, badMsg, http.StatusBadRequest)
}

// existingIntel 已在库里的情报键：导入时同来源的刷新级别与到期，别的来源的不碰。
type existingIntel struct {
	id     uuid.UUID
	source string
}

// existingIntelKeys 按导入集合分批查库中已存在的 (kind, value) 键，避免整表加载。
func existingIntelKeys(ctx context.Context, db *ent.Client, byKind map[string][]string) (map[string]existingIntel, error) {
	seen := make(map[string]existingIntel)
	for kind, vals := range byKind {
		for start := 0; start < len(vals); start += intelBatchChunk {
			end := min(start+intelBatchChunk, len(vals))
			rows, err := db.Intel.Query().
				Where(entintel.KindEQ(entintel.Kind(kind)), entintel.ValueIn(vals[start:end]...)).
				Select(entintel.FieldID, entintel.FieldKind, entintel.FieldValue, entintel.FieldSource).
				All(ctx)
			if err != nil {
				return nil, err
			}
			for _, row := range rows {
				seen[string(row.Kind)+":"+row.Value] = existingIntel{row.ID, row.Source}
			}
		}
	}
	return seen, nil
}

func isFeedSource(source string) bool { return strings.HasPrefix(source, "feed:") }

type intelSourceCount struct {
	Source string `json:"source"`
	Count  int    `json:"count"`
}

// revokeIntelNotIn 撤销某来源下不在 keep（kind:value）里的条目，返回撤销条数。
func revokeIntelNotIn(ctx context.Context, tx *ent.Tx, source string, keep map[string]bool) (int, error) {
	rows, err := tx.Intel.Query().
		Where(entintel.SourceEQ(source)).
		Select(entintel.FieldID, entintel.FieldKind, entintel.FieldValue).
		All(ctx)
	if err != nil {
		return 0, err
	}
	var stale []uuid.UUID
	for _, row := range rows {
		if !keep[string(row.Kind)+":"+row.Value] {
			stale = append(stale, row.ID)
		}
	}
	revoked := 0
	for start := 0; start < len(stale); start += intelBatchChunk {
		n, err := tx.Intel.Delete().Where(entintel.IDIn(stale[start:min(start+intelBatchChunk, len(stale))]...)).Exec(ctx)
		if err != nil {
			return revoked, err
		}
		revoked += n
	}
	return revoked, nil
}

type intelRow struct {
	ID            uuid.UUID  `json:"id"`
	CreatedAt     time.Time  `json:"createdAt"`
	Kind          string     `json:"kind"`
	Value         string     `json:"value"`
	Source        string     `json:"source"`
	Severity      int16      `json:"severity"`
	Note          *string    `json:"note"`
	ExpiresAt     *time.Time `json:"expiresAt"`
	MatchedCount  int        `json:"matchedCount"`
	LastMatchedAt *time.Time `json:"lastMatchedAt"`
}

func toIntelRow(r *ent.Intel) intelRow {
	return intelRow{
		ID: r.ID, CreatedAt: r.CreatedAt, Kind: string(r.Kind), Value: r.Value,
		Source: r.Source, Severity: r.Severity, Note: r.Note, ExpiresAt: r.ExpiresAt,
		MatchedCount: r.MatchedCount, LastMatchedAt: r.LastMatchedAt,
	}
}

func mapIntel(api *http.ServeMux, db *ent.Client, store *intel.Store) {
	api.HandleFunc("GET /api/intel", func(w http.ResponseWriter, r *http.Request) {
		// 订阅条目成千上万，单独在订阅卡片里看，列表只放手工与导入的情报
		rows, err := db.Intel.Query().
			Where(entintel.Not(entintel.SourceHasPrefix("feed:"))).
			Order(ent.Desc(entintel.FieldCreatedAt)).
			Limit(500).
			All(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		out := make([]intelRow, len(rows))
		for i, row := range rows {
			out[i] = toIntelRow(row)
		}
		writeJSON(w, out)
	})

	// 批量导入：一行一个 IOC，类型自动识别。适合直接粘贴情报源导出的清单。
	api.HandleFunc("POST /api/intel/import", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Text     string `json:"text"`
			Source   string `json:"source"`
			Severity int16  `json:"severity"`
			// 有效期天数，0 表示长期有效
			ExpiresInDays int `json:"expiresInDays"`
			// 替换该来源：本次清单里没有的旧条目一并撤销
			Replace bool `json:"replace"`
		}
		if err := decodeIntelBody(w, r, maxIntelImportBytes, &body); err != nil {
			writeBodyError(w, err, "text 必填")
			return
		}
		if strings.TrimSpace(body.Text) == "" {
			http.Error(w, "text 必填", http.StatusBadRequest)
			return
		}
		if body.Source == "" {
			body.Source = "import"
		}
		// feed: 前缀归订阅同步所有，导入写进去会被当成订阅条目刷新、清理
		if isFeedSource(body.Source) {
			http.Error(w, "来源不能以 feed: 开头", http.StatusBadRequest)
			return
		}
		if body.Severity == 0 {
			body.Severity = 4
		}
		if !validIntelSeverity(body.Severity) {
			http.Error(w, "severity 必须在 1 到 5 之间", http.StatusBadRequest)
			return
		}
		var expires *time.Time
		if body.ExpiresInDays > 0 {
			t := time.Now().AddDate(0, 0, body.ExpiresInDays)
			expires = &t
		}

		type candidate struct{ kind, value string }
		var candidates []candidate
		byKind := map[string][]string{}
		inBatch := map[string]bool{}
		var skipped int
		for _, line := range strings.Split(body.Text, "\n") {
			rawVal := strings.TrimSpace(line)
			if rawVal == "" || strings.HasPrefix(rawVal, "#") {
				continue
			}
			kind, value := detectKind(rawVal)
			switch kind {
			case "ip":
				norm, ok := validIntelIP(value)
				if !ok {
					skipped++
					continue
				}
				value = norm
			case "fuzzy":
				norm, err := intel.NormalizeTLSH(value)
				if err != nil {
					skipped++
					continue
				}
				value = norm
			}
			key := kind + ":" + value
			if inBatch[key] {
				skipped++
				continue
			}
			inBatch[key] = true
			candidates = append(candidates, candidate{kind, value})
			byKind[kind] = append(byKind[kind], value)
		}
		if len(candidates)+skipped == 0 {
			http.Error(w, "没有可导入的条目", http.StatusBadRequest)
			return
		}
		// 一条有效值都没有还替换，等于清空整个来源，多半是贴错了
		if body.Replace && len(candidates) == 0 {
			http.Error(w, "没有有效条目，拒绝替换该来源", http.StatusBadRequest)
			return
		}

		existing, err := existingIntelKeys(r.Context(), db, byKind)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		// 同来源重复导入就是更新：刷新级别与到期；别的来源（手工、其他导入、订阅）已有的值跳过不抢
		var fresh []candidate
		var refresh []uuid.UUID
		for _, c := range candidates {
			e, ok := existing[c.kind+":"+c.value]
			switch {
			case !ok:
				fresh = append(fresh, c)
			case e.source == body.Source:
				refresh = append(refresh, e.id)
			default:
				skipped++
			}
		}
		// 新建、刷新、替换放在同一事务里：某步失败就整体回滚，不留下半截导入
		var revoked int
		err = withTx(r, db, func(tx *ent.Tx) error {
			for start := 0; start < len(fresh); start += intelBatchChunk {
				creates := make([]*ent.IntelCreate, 0, intelBatchChunk)
				for _, c := range fresh[start:min(start+intelBatchChunk, len(fresh))] {
					creates = append(creates, tx.Intel.Create().
						SetKind(entintel.Kind(c.kind)).
						SetValue(c.value).
						SetSource(body.Source).
						SetSeverity(body.Severity).
						SetNillableExpiresAt(expires))
				}
				if _, err := tx.Intel.CreateBulk(creates...).Save(r.Context()); err != nil {
					return err
				}
			}
			for start := 0; start < len(refresh); start += intelBatchChunk {
				upd := tx.Intel.Update().
					Where(entintel.IDIn(refresh[start:min(start+intelBatchChunk, len(refresh))]...)).
					SetSeverity(body.Severity)
				if expires == nil {
					upd.ClearExpiresAt()
				} else {
					upd.SetExpiresAt(*expires)
				}
				if _, err := upd.Save(r.Context()); err != nil {
					return err
				}
			}
			if !body.Replace {
				return nil
			}
			n, err := revokeIntelNotIn(r.Context(), tx, body.Source, inBatch)
			revoked = n
			return err
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		store.Reload(r.Context())
		audit.Log(r.Context(), db, r, "intel_imported", body.Source,
			fmt.Sprintf("imported=%d updated=%d revoked=%d", len(fresh), len(refresh), revoked))
		writeJSON(w, map[string]int{"imported": len(fresh), "updated": len(refresh), "skipped": skipped, "revoked": revoked})
	})

	// 来源分组：列表只回最近 500 条，按来源的条数要以库为准，批量撤销前给人看清范围
	api.HandleFunc("GET /api/intel/sources", func(w http.ResponseWriter, r *http.Request) {
		var out []intelSourceCount
		err := db.Intel.Query().
			Where(entintel.Not(entintel.SourceHasPrefix("feed:"))).
			GroupBy(entintel.FieldSource).
			Aggregate(ent.Count()).
			Scan(r.Context(), &out)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if out == nil {
			out = []intelSourceCount{}
		}
		writeJSON(w, out)
	})

	// 按来源批量撤销：与单条撤销同为硬删，订阅条目归订阅管理，不在这里删
	api.HandleFunc("DELETE /api/intel", func(w http.ResponseWriter, r *http.Request) {
		source := r.URL.Query().Get("source")
		if source == "" || isFeedSource(source) {
			http.Error(w, "source 必填，且不能是订阅来源", http.StatusBadRequest)
			return
		}
		n, err := db.Intel.Delete().Where(entintel.SourceEQ(source)).Exec(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		store.Reload(r.Context())
		audit.Log(r.Context(), db, r, "intel_source_deleted", source, fmt.Sprintf("revoked=%d", n))
		writeJSON(w, map[string]int{"revoked": n})
	})

	api.HandleFunc("POST /api/intel", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Kind     string `json:"kind"`
			Value    string `json:"value"`
			Source   string `json:"source"`
			Severity int16  `json:"severity"`
			Note     string `json:"note"`
			// 有效期天数，0 表示长期有效
			ExpiresInDays int `json:"expiresInDays"`
		}
		if err := decodeIntelBody(w, r, maxIntelBodyBytes, &body); err != nil {
			writeBodyError(w, err, "value 必填")
			return
		}
		if strings.TrimSpace(body.Value) == "" {
			http.Error(w, "value 必填", http.StatusBadRequest)
			return
		}
		if body.Severity != 0 && !validIntelSeverity(body.Severity) {
			http.Error(w, "severity 必须在 1 到 5 之间", http.StatusBadRequest)
			return
		}
		// 与批量导入一致：feed: 前缀归订阅同步所有
		if isFeedSource(body.Source) {
			http.Error(w, "来源不能以 feed: 开头", http.StatusBadRequest)
			return
		}
		kind, value := detectKind(strings.TrimSpace(body.Value))
		if body.Kind != "" {
			kind = body.Kind
		}
		if kind != "ip" && kind != "domain" && kind != "hash" && kind != "fuzzy" {
			http.Error(w, "kind 只能是 ip / domain / hash / fuzzy", http.StatusBadRequest)
			return
		}
		if kind == "ip" {
			norm, ok := validIntelIP(value)
			if !ok {
				http.Error(w, "IP 地址无效或属于私网/保留地址", http.StatusBadRequest)
				return
			}
			value = norm
		}
		if kind == "fuzzy" {
			norm, err := intel.NormalizeTLSH(value)
			if err != nil {
				http.Error(w, "fuzzy 必须是 70 位十六进制 TLSH（可带 T1 前缀）", http.StatusBadRequest)
				return
			}
			value = norm
		}

		create := db.Intel.Create().
			SetKind(entintel.Kind(kind)).
			SetValue(value)
		if body.Source != "" {
			create.SetSource(body.Source)
		}
		if body.Severity != 0 {
			create.SetSeverity(body.Severity)
		}
		if body.Note != "" {
			create.SetNote(body.Note)
		}
		if body.ExpiresInDays > 0 {
			create.SetExpiresAt(time.Now().AddDate(0, 0, body.ExpiresInDays))
		}
		row, err := create.Save(r.Context())
		if ent.IsConstraintError(err) {
			http.Error(w, "该 IOC 已存在", http.StatusConflict)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		store.Reload(r.Context())
		audit.Log(r.Context(), db, r, "intel_created", row.ID.String(), kind+":"+value)
		w.WriteHeader(http.StatusCreated)
		writeJSON(w, toIntelRow(row))
	})

	api.HandleFunc("DELETE /api/intel/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, err := uuid.Parse(r.PathValue("id"))
		if err != nil {
			http.Error(w, "无效的 id", http.StatusBadRequest)
			return
		}
		err = db.Intel.DeleteOneID(id).Exec(r.Context())
		if ent.IsNotFound(err) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		store.Reload(r.Context())
		audit.Log(r.Context(), db, r, "intel_deleted", id.String(), "")
		w.WriteHeader(http.StatusNoContent)
	})
}

// detectKind 按取值形态识别 IOC 类型：IP 字面量 / 十六进制精确哈希（MD5、SHA-1、SHA-256）/
// 70 位 TLSH 模糊哈希（可带 T1 前缀，归一化为 70 位小写）/ 其余当域名。
// 域名与哈希统一小写，与匹配侧的归一化保持一致。
func detectKind(v string) (string, string) {
	if _, err := netip.ParseAddr(v); err == nil {
		return "ip", v
	}
	lower := strings.ToLower(strings.TrimSpace(v))
	if l := len(lower); (l == 32 || l == 40 || l == 64) && isHex(lower) {
		return "hash", lower
	}
	if norm, err := intel.NormalizeTLSH(lower); err == nil {
		return "fuzzy", norm
	}
	return "domain", strings.TrimSuffix(lower, ".")
}

func isHex(s string) bool {
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
