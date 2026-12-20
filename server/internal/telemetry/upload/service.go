package upload

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"openxdr/server/internal/aiconf"
	"openxdr/server/internal/containment"
	"openxdr/server/internal/notify"
	"openxdr/server/internal/sigma"
	"openxdr/server/internal/telemetry/payload"
)

// IngestCounters 昨日进程内摄入计数（重启清零，仅作量级参考）。
type IngestCounters struct {
	Processed, Duplicates, FailedDecode, FailedPoison, FailedProcess, DroppedEvents int64
}

// Sources 由 main.go 注入的运行期信息与开关，不复制业务逻辑。
type Sources struct {
	Version, Build, Commit, GoVersion, OS, Arch string
	Deployment                                  payload.Deployment
	AIConfig                                    func() aiconf.Config
	Rules                                       sigma.Catalog
	NotifyTarget                                func(ctx context.Context) notify.Target
	ResponseEnabled                             bool
	ContainmentEnabled                          bool
	ContainmentScope                            string
	ContainmentStatus                           func(ctx context.Context) (containment.Status, error)
	DecoyEnabled                                func(ctx context.Context) bool
	RetentionDays                               func() int
	ArchiveEnabled                              bool
	Selfwatch                                   bool
	Ingest                                      func() IngestCounters
}

// Service 按层采集、预览与上传遥测。
type Service struct {
	store    *Store
	db       *sql.DB
	src      Sources
	interval time.Duration
	client   *http.Client
	now      func() time.Time
}

// NewService 构造上传服务；TELEMETRY_INTERVAL_SECONDS 默认 600。
func NewService(store *Store, sqlDB *sql.DB, src Sources) *Service {
	interval := 600
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("TELEMETRY_INTERVAL_SECONDS"))); err == nil && v > 0 {
		interval = v
	}
	if store != nil {
		store.attachDB(sqlDB)
	}
	return &Service{
		store:    store,
		db:       sqlDB,
		src:      src,
		interval: time.Duration(interval) * time.Second,
		// 不跟随重定向：307/308 会把整包与安装 ID 重发到别的主机
		client: &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
		now: func() time.Time { return time.Now().UTC() },
	}
}

// yesterday 返回最近一个完整 UTC 日。
func (s *Service) yesterday() time.Time {
	n := s.now().UTC()
	return time.Date(n.Year(), n.Month(), n.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, -1)
}

// build 构建载荷。settings 提供 installId/盐版本/同意信息；tiers 已规范化。
func (s *Service) build(ctx context.Context, st Settings, tiers []string, salt []byte, installID string) (*payload.Payload, error) {
	day := s.yesterday()
	dayStr := day.Format("2006-01-02")
	ps := payload.NewPseudonymizer(salt)
	c := &collector{
		svc:    s,
		db:     s.db,
		ps:     ps,
		day:    day,
		dayStr: dayStr,
		from:   day,
		to:     day.AddDate(0, 0, 1),
	}
	p := &payload.Payload{
		SchemaVersion: payload.SchemaVersion,
		BatchID:       uuid.NewString(),
		InstallID:     installID,
		SentAt:        s.now().UTC(),
		Window:        payload.Window{From: dayStr, To: dayStr},
		Server: payload.Server{
			Version:    s.src.Version,
			Build:      s.src.Build,
			Commit:     s.src.Commit,
			GoVersion:  s.src.GoVersion,
			OS:         s.src.OS,
			Arch:       s.src.Arch,
			Deployment: s.src.Deployment,
		},
		Consent: payload.Consent{
			Version:       st.ConsentVersion,
			Tiers:         tiers,
			GrantedAt:     st.GrantedAt,
			GrantedByRole: "admin",
		},
		Pseudonym: payload.Pseudonym{SaltVersion: st.SaltVersion},
	}
	if p.Consent.Version < 1 {
		p.Consent.Version = consentVersion
	}
	if p.Server.Version == "" {
		p.Server.Version = "dev"
	}
	if p.Server.Build == "" {
		if p.Server.Version != "dev" {
			p.Server.Build = "release"
		} else {
			p.Server.Build = "dev"
		}
	}
	if p.Server.Deployment.Mode == "" {
		p.Server.Deployment.Mode = "standalone"
	}
	if p.Pseudonym.SaltVersion < 1 {
		p.Pseudonym.SaltVersion = 1
	}
	if p.Consent.GrantedAt == "" {
		p.Consent.GrantedAt = s.now().UTC().Format(time.RFC3339)
	}
	for _, tier := range tiers {
		var err error
		switch tier {
		case payload.TierProfile:
			p.Tiers.Profile, err = c.collectProfile(ctx)
		case payload.TierDetection:
			p.Tiers.Detection, err = c.collectDetection(ctx)
		case payload.TierResponse:
			p.Tiers.Response, err = c.collectResponse(ctx)
		case payload.TierCollection:
			p.Tiers.Collection, err = c.collectCollection(ctx)
		case payload.TierAIUsage:
			p.Tiers.AIUsage, err = c.collectAIUsage(ctx)
		case payload.TierStructuredSamples:
			p.Tiers.StructuredSamples, err = c.collectStructuredSamples(ctx)
		case payload.TierTextSamples:
			p.Tiers.TextSamples, err = c.collectTextSamples(ctx)
		default:
			err = fmt.Errorf("未知遥测层 %q", tier)
		}
		if err != nil {
			return nil, fmt.Errorf("采集 %s 层失败: %w", tier, err)
		}
	}
	p.Stats.SamplesDropped = c.stats
	return p, nil
}

// Preview 构建不落库、不上传的载荷；空层用已保存层。
func (s *Service) Preview(ctx context.Context, tiers []string) (*payload.Payload, error) {
	if len(tiers) == 0 {
		v, err := s.store.View(ctx)
		if err != nil {
			return nil, err
		}
		tiers = v.Tiers
	}
	norm, err := normalizeTiers(tiers)
	if err != nil {
		return nil, err
	}
	if len(norm) == 0 {
		return nil, errors.New("未选择任何层")
	}
	st, err := s.store.Load(ctx)
	if err != nil {
		return nil, err
	}
	installID := st.InstallID
	if installID == "" {
		installID = uuid.NewString()
	}
	var salt []byte
	if len(st.SaltSealed) > 0 {
		salt, err = s.store.openSalt(st.SaltSealed)
	} else {
		// 从未开启过还没有安装盐：用一次性随机盐，不用公开的固定开发盐（否则预览里的令牌可被字典反推）
		salt, err = generateSalt()
	}
	if err != nil {
		return nil, err
	}
	p, err := s.build(ctx, st, norm, salt, installID)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	p.Stats.Bytes = len(raw)
	if errs := payload.Validate(p, salt); len(errs) > 0 {
		return nil, fmt.Errorf("载荷校验失败: %s", strings.Join(errs, "；"))
	}
	return p, nil
}

// UploadNow 立即构建并上传昨日载荷；未开启返回 ErrDisabled。
func (s *Service) UploadNow(ctx context.Context) (*UploadRecord, error) {
	st, err := s.store.Load(ctx)
	if err != nil {
		return nil, err
	}
	if !st.Enabled {
		return nil, ErrDisabled
	}
	norm, err := normalizeTiers(st.Tiers)
	if err != nil {
		return nil, err
	}
	if len(norm) == 0 {
		return nil, errors.New("遥测已开启但未勾选任何层")
	}
	salt, err := s.store.Salt(ctx)
	if err != nil {
		return nil, err
	}
	p, err := s.build(ctx, st, norm, salt, st.InstallID)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	p.Stats.Bytes = len(raw)
	if errs := payload.Validate(p, salt); len(errs) > 0 {
		return nil, fmt.Errorf("载荷校验失败: %s", strings.Join(errs, "；"))
	}
	return s.Upload(ctx, p)
}

// Upload 压缩并 POST 载荷，写 telemetry_uploads 并返回记录；上传失败也返回失败记录（err 仅在本地编码/落库失败时非 nil）。
func (s *Service) Upload(ctx context.Context, p *payload.Payload) (*UploadRecord, error) {
	if p == nil {
		return nil, errors.New("载荷为空")
	}
	// 先序列化一次算未压缩字节数，回填后再序列化（保证 bytes 与实际发送内容一致）
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	// 回填未压缩字节数后重新序列化；bytes 位数变化时再迭代到稳定
	for i := 0; i < 3; i++ {
		if p.Stats.Bytes == len(raw) {
			break
		}
		p.Stats.Bytes = len(raw)
		raw, err = json.Marshal(p)
		if err != nil {
			return nil, err
		}
	}
	if errs := payload.Validate(p, nil); len(errs) > 0 {
		return nil, fmt.Errorf("载荷校验失败: %s", strings.Join(errs, "；"))
	}
	sum := sha256.Sum256(raw)
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	if _, err := zw.Write(raw); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	st, err := s.store.Load(ctx)
	if err != nil {
		return nil, err
	}
	endpoint := s.store.effectiveEndpoint(st)
	rec := UploadRecord{
		BatchID:    p.BatchID,
		WindowFrom: p.Window.From,
		WindowTo:   p.Window.To,
		Tiers:      append([]string(nil), p.Consent.Tiers...),
		Bytes:      int64(len(raw)),
		SentAt:     s.now().UTC().Format(time.RFC3339),
	}
	httpStatus, errMsg := s.post(ctx, endpoint, p.InstallID, gz.Bytes())
	rec.HTTPStatus = httpStatus
	if errMsg == "" {
		rec.Status = "sent"
	} else {
		rec.Status = "failed"
		rec.Error = truncateBytes(errMsg, 500)
	}
	if err := s.recordUpload(ctx, rec, hex.EncodeToString(sum[:]), endpoint); err != nil {
		slog.Warn("记录遥测上传结果失败", "batch", rec.BatchID, "err", err)
	}
	s.store.recordUpload(ctx, rec)
	return &rec, nil
}

// post 发送 gzip JSON；返回 HTTP 状态码与错误文本（空表示 2xx 成功）。
func (s *Service) post(ctx context.Context, endpoint, installID string, body []byte) (int, string) {
	reqCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, "构造请求失败: " + err.Error()
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("X-OpenXDR-Install", installID)
	req.Header.Set("X-OpenXDR-Schema", strconv.Itoa(payload.SchemaVersion))
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, "发送失败: " + err.Error()
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 8192))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return resp.StatusCode, ""
	}
	return resp.StatusCode, fmt.Sprintf("接收端返回 HTTP %d", resp.StatusCode)
}

// recordUpload 写 telemetry_uploads（失败也记，供界面与 Run 判断昨日是否已成功）。
func (s *Service) recordUpload(ctx context.Context, rec UploadRecord, sha, endpoint string) error {
	if s.db == nil {
		return nil
	}
	from, err1 := time.Parse("2006-01-02", rec.WindowFrom)
	to, err2 := time.Parse("2006-01-02", rec.WindowTo)
	if err1 != nil || err2 != nil {
		return fmt.Errorf("窗口日期无效: %s..%s", rec.WindowFrom, rec.WindowTo)
	}
	sentAt, err := time.Parse(time.RFC3339, rec.SentAt)
	if err != nil {
		sentAt = s.now().UTC()
	}
	_, err = s.db.ExecContext(ctx, `
INSERT INTO telemetry_uploads (batch_id, window_from, window_to, tiers, payload_sha256, bytes, status, http_status, error, sent_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
ON CONFLICT (batch_id) DO UPDATE SET status=EXCLUDED.status, http_status=EXCLUDED.http_status, error=EXCLUDED.error, sent_at=EXCLUDED.sent_at`,
		rec.BatchID, from, to, formatTextArray(rec.Tiers), sha, rec.Bytes, rec.Status, rec.HTTPStatus, rec.Error, sentAt)
	return err
}

// hasSentYesterday 昨日（UTC）是否已有成功上传记录。
func (s *Service) hasSentYesterday(ctx context.Context, day time.Time) (bool, error) {
	if s.db == nil {
		return false, nil
	}
	var exists bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM telemetry_uploads WHERE window_to = $1 AND status = 'sent')`, day).Scan(&exists)
	return exists, err
}

// Run 每 TELEMETRY_INTERVAL_SECONDS 检查：开启且昨日无成功上传则补传。
func (s *Service) Run(ctx context.Context) {
	interval := s.interval
	if interval <= 0 {
		interval = 10 * time.Minute
	}
	check := func() {
		st, err := s.store.Load(ctx)
		if err != nil {
			slog.Warn("遥测定时检查读取设置失败", "err", err)
			return
		}
		if !st.Enabled {
			return
		}
		day := s.yesterday()
		sent, err := s.hasSentYesterday(ctx, day)
		if err != nil {
			slog.Warn("遥测定时检查上传记录失败", "err", err)
			return
		}
		if sent {
			return
		}
		rec, err := s.UploadNow(ctx)
		if err != nil {
			slog.Warn("遥测定时上传失败", "day", day.Format("2006-01-02"), "err", err)
			return
		}
		if rec != nil {
			slog.Info("遥测定时上传完成", "batch", rec.BatchID, "status", rec.Status, "bytes", rec.Bytes, "http", rec.HTTPStatus)
		}
	}
	check()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			check()
		}
	}
}

// ForgetRemote 尽力通知接收端删除旧安装数据：DELETE <endpoint 去掉 /v1/batches>/install/<installID>。
func (s *Service) ForgetRemote(ctx context.Context, endpoint, installID string) error {
	if strings.TrimSpace(endpoint) == "" {
		endpoint = s.store.defaultEndpoint
	}
	if installID == "" || endpoint == "" {
		return nil
	}
	base := strings.TrimRight(endpoint, "/")
	base = strings.TrimSuffix(base, "/v1/batches")
	u, err := url.Parse(base + "/install/" + url.PathEscape(installID))
	if err != nil {
		return err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodDelete, u.String(), nil)
	if err != nil {
		return err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("接收端删除返回 HTTP %d", resp.StatusCode)
	}
	return nil
}

// truncateBytes 按 UTF-8 安全截断到 max 字节。
func truncateBytes(s string, max int) string {
	if len(s) <= max {
		return s
	}
	if max <= 0 {
		return ""
	}
	b := []byte(s[:max])
	for len(b) > 0 && b[len(b)-1]&0xC0 == 0x80 {
		b = b[:len(b)-1]
	}
	return string(b)
}

// formatTextArray 把字符串切片编码为 PostgreSQL text[] 字面量（pgx stdlib 不直接扫描 []string）。
func formatTextArray(items []string) string {
	if len(items) == 0 {
		return "{}"
	}
	parts := make([]string, len(items))
	for i, it := range items {
		parts[i] = `"` + strings.ReplaceAll(strings.ReplaceAll(it, `\`, `\\`), `"`, `\"`) + `"`
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// parseTextArray 解析 PostgreSQL text[] 字面量（支持引号与转义）。
func parseTextArray(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "{}" || raw == "NULL" {
		return []string{}
	}
	raw = strings.TrimPrefix(raw, "{")
	raw = strings.TrimSuffix(raw, "}")
	out := []string{}
	var cur strings.Builder
	inQuote, quoted, escaped := false, false, false
	flush := func() {
		out = append(out, cur.String())
		cur.Reset()
		quoted = false
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		switch {
		case c == '\\':
			escaped = true
		case c == '"':
			inQuote = !inQuote
			quoted = true
		case c == ',' && !inQuote:
			flush()
		case (c == ' ' || c == '\t') && !inQuote && !quoted && cur.Len() == 0:
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 || quoted || len(out) > 0 {
		flush()
	}
	return out
}
