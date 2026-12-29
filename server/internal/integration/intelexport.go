package integration

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	entintel "openxdr/server/ent/intel"
	"openxdr/server/internal/intel"
)

var (
	exportKinds   = []string{"ip", "domain", "hash"}
	exportSources = []string{"manual", "confirmed", intel.SourceBlocked}
	// 平台自己会写的其余来源：眼下一条都没有也算认识
	optionalSources = []string{"import", "virustotal"}
)

// exportIntel 导出情报给探针与 WAF；需要 intel:read。情报库是全局的，正在生效的封锁只给授权组的。
func (s *Service) exportIntel(w http.ResponseWriter, r *http.Request) {
	p := r.Context().Value(principalKey{}).(principal)
	format := "json"
	query := intel.ExportQuery{Kinds: exportKinds, Sources: exportSources, Groups: p.Groups}
	for key, values := range r.URL.Query() {
		value, valid := values[0], len(values) == 1
		switch key {
		case "format":
			format = value
			valid = valid && (value == "json" || value == "csv")
		case "kinds":
			query.Kinds = strings.Split(value, ",")
			valid = valid && !slices.ContainsFunc(query.Kinds, func(k string) bool { return !slices.Contains(exportKinds, k) })
		case "sources":
			query.Sources = strings.Split(value, ",")
			valid = valid && len(query.Sources) <= 50 && utf8.ValidString(value) && !strings.Contains(value, "\x00")
		default:
			valid = false
		}
		if !valid {
			Error(w, 400, "invalid_argument", "unknown or repeated query parameter, or an invalid value")
			return
		}
	}
	for _, source := range query.Sources {
		if slices.Contains(exportSources, source) || slices.Contains(optionalSources, source) || strings.HasPrefix(source, "feed:") {
			continue
		}
		known, err := s.DB.Intel.Query().Where(entintel.SourceEQ(source)).Exist(r.Context())
		if err != nil {
			Error(w, 503, "unavailable", "the query is temporarily unavailable")
			return
		}
		if !known {
			Error(w, 400, "invalid_argument", "sources contains an unknown source")
			return
		}
	}
	indicators, err := intel.Export(r.Context(), s.DB, query, time.Now())
	if errors.Is(err, intel.ErrTooMany) {
		Error(w, 503, "unavailable", fmt.Sprintf("more than %d indicators match; narrow kinds or sources", intel.MaxExport))
		return
	}
	if err != nil {
		Error(w, 503, "unavailable", "the query is temporarily unavailable")
		return
	}
	RecordActivity(r.Context(), s.DB, p.Integration.ID, "intel", 1)
	var body []byte
	if format == "csv" {
		body = intelCSV(indicators)
	} else {
		body, _ = json.Marshal(indicators)
	}
	sum := sha256.Sum256(body)
	etag := `"` + hex.EncodeToString(sum[:]) + `"`
	w.Header().Set("ETag", etag)
	if etagMatches(r.Header.Values("If-None-Match"), etag) {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if format == "json" {
		JSON(w, 200, map[string]any{"generatedAt": time.Now().UTC(), "indicators": json.RawMessage(body)})
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(body)
}

// etagMatches 按弱比较认：nginx 压缩响应时会把强 ETag 改写成 W/ 开头
func etagMatches(headers []string, etag string) bool {
	for _, tag := range strings.Split(strings.Join(headers, ","), ",") {
		if tag = strings.TrimSpace(tag); tag == "*" || strings.TrimPrefix(tag, "W/") == etag {
			return true
		}
	}
	return false
}

// intelCSV 列与 omniel 的 CSV 情报源一致。每格都以固定前缀或校验过的取值开头，不会被表格软件当成公式；
// 来源名里的引号与换行由 encoding/csv 转义。
func intelCSV(indicators []intel.Indicator) []byte {
	var buf bytes.Buffer
	c := csv.NewWriter(&buf)
	_ = c.Write([]string{"type", "value", "source", "confidence", "tags", "expires"})
	for _, i := range indicators {
		var tags, expires string
		if i.Severity != nil {
			tags = fmt.Sprintf("severity:%d", *i.Severity)
		}
		if i.Expires != nil {
			expires = i.Expires.Format(time.RFC3339)
		}
		_ = c.Write([]string{i.Type, i.Value, i.Source, "", tags, expires})
	}
	c.Flush()
	return buf.Bytes()
}
