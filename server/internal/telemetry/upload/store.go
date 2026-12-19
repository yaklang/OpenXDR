package upload

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/setting"
	"openxdr/server/internal/hostimport"
	"openxdr/server/internal/telemetry/payload"
)

const settingKey = "telemetry"
const saltBinding = "setting:telemetry:salt"
const consentVersion = 1

var (
	// ErrNoVault 未配置 HOST_CREDENTIAL_KEY，无法封装安装盐。
	ErrNoVault = errors.New("未配置 HOST_CREDENTIAL_KEY，无法启用遥测")
	// ErrLocked 环境变量 TELEMETRY_DISABLED=true 硬关闭遥测，控制台无法开启。
	ErrLocked = errors.New("遥测已被环境变量 TELEMETRY_DISABLED 锁定，无法开启")
	// ErrDisabled 遥测未开启，不能上传。
	ErrDisabled = errors.New("遥测未开启")
)

// Settings settings 表键 "telemetry" 的 JSON 结构。
type Settings struct {
	Enabled        bool     `json:"enabled"`
	Tiers          []string `json:"tiers"`
	Endpoint       string   `json:"endpoint"`
	InstallID      string   `json:"installId"`
	SaltVersion    int      `json:"saltVersion"`
	SaltSealed     []byte   `json:"saltSealed,omitempty"`
	ConsentVersion int      `json:"consentVersion"`
	GrantedAt      string   `json:"grantedAt,omitempty"`
	GrantedBy      string   `json:"grantedBy,omitempty"`
	LastUploadAt   string   `json:"lastUploadAt,omitempty"`
	LastBatchID    string   `json:"lastBatchId,omitempty"`
	LastStatus     string   `json:"lastStatus,omitempty"`
	LastError      string   `json:"lastError,omitempty"`
}

// Update 控制台保存的遥测设置。
type Update struct {
	Enabled  bool
	Tiers    []string
	Endpoint string
	Actor    string
}

// UploadRecord 一条上传记录（telemetry_uploads 行）。
type UploadRecord struct {
	BatchID    string   `json:"batchId"`
	WindowFrom string   `json:"windowFrom"`
	WindowTo   string   `json:"windowTo"`
	Tiers      []string `json:"tiers"`
	Bytes      int64    `json:"bytes"`
	Status     string   `json:"status"`
	HTTPStatus int      `json:"httpStatus"`
	Error      string   `json:"error,omitempty"`
	SentAt     string   `json:"sentAt"`
}

// View 控制台展示的遥测状态（不含盐）。
type View struct {
	Enabled           bool              `json:"enabled"`
	Tiers             []string          `json:"tiers"`
	Endpoint          string            `json:"endpoint"`
	EffectiveEndpoint string            `json:"effectiveEndpoint"`
	InstallID         string            `json:"installId"`
	SaltVersion       int               `json:"saltVersion"`
	ConsentVersion    int               `json:"consentVersion"`
	GrantedAt         string            `json:"grantedAt,omitempty"`
	GrantedBy         string            `json:"grantedBy,omitempty"`
	VaultAvailable    bool              `json:"vaultAvailable"`
	LockedByEnv       bool              `json:"lockedByEnv"`
	TierDefs          []payload.TierDef `json:"tierDefs"`
	DefaultEndpoint   string            `json:"defaultEndpoint"`
	LastUpload        *UploadRecord     `json:"lastUpload,omitempty"`
	Uploads           []UploadRecord    `json:"uploads,omitempty"`
}

// Store 遥测设置的读写与安装盐管理。设置存 settings 表键 "telemetry"，上传历史存 telemetry_uploads。
type Store struct {
	db              *ent.Client
	vault           *hostimport.Vault
	defaultEndpoint string
	disabledByEnv   bool

	// sqlDB 由 NewService 注入，用于查 telemetry_uploads；Store 自身只碰 settings 表
	mu    sync.RWMutex
	sqlDB *sql.DB

	// 单元测试用的内存设置（db 为空时生效）
	testSettings *Settings
	testSalt     []byte
}

// NewStore 构造设置存储。defaultEndpoint 取 TELEMETRY_ENDPOINT，可以为空：不内置接收地址，
// 没有可用地址时不能开启（数据只发往部署方明确指定的接收端）；
// disabledByEnv 为 true 时控制台无法开启（硬关闭）。
func NewStore(db *ent.Client, vault *hostimport.Vault, defaultEndpoint string, disabledByEnv bool) *Store {
	return &Store{
		db:              db,
		vault:           vault,
		defaultEndpoint: strings.TrimRight(strings.TrimSpace(defaultEndpoint), "/"),
		disabledByEnv:   disabledByEnv,
	}
}

// effectiveEndpoint 设置里填了就用设置的，否则用默认地址。
func (s *Store) effectiveEndpoint(st Settings) string {
	if e := strings.TrimSpace(st.Endpoint); e != "" {
		return e
	}
	return s.defaultEndpoint
}

// Load 读取设置；从未保存过返回默认关闭的空设置。
func (s *Store) Load(ctx context.Context) (Settings, error) {
	st, err := s.load(ctx)
	// TELEMETRY_DISABLED=true 时库里开着也按关闭处理：后台上传与立即上传都停，解除锁定后恢复
	if s.disabledByEnv {
		st.Enabled = false
	}
	return st, err
}

func (s *Store) load(ctx context.Context) (Settings, error) {
	if s.db == nil && s.testSettings != nil {
		cp := *s.testSettings
		if cp.Tiers == nil {
			cp.Tiers = []string{}
		}
		return cp, nil
	}
	row, err := s.db.Setting.Get(ctx, settingKey)
	if ent.IsNotFound(err) {
		return Settings{ConsentVersion: consentVersion, Tiers: []string{}}, nil
	}
	if err != nil {
		return Settings{}, fmt.Errorf("读取遥测设置失败: %w", err)
	}
	var st Settings
	if err := json.Unmarshal(row.Value, &st); err != nil {
		return Settings{}, fmt.Errorf("遥测设置损坏: %w", err)
	}
	if st.Tiers == nil {
		st.Tiers = []string{}
	}
	if st.ConsentVersion == 0 {
		st.ConsentVersion = consentVersion
	}
	return st, nil
}

// writeSettings 写入 settings 键 "telemetry"（先更新，不存在则创建）。
func (s *Store) writeSettings(ctx context.Context, st Settings) error {
	if st.Tiers == nil {
		st.Tiers = []string{}
	}
	value, err := json.Marshal(st)
	if err != nil {
		return err
	}
	n, err := s.db.Setting.Update().Where(setting.IDEQ(settingKey)).SetValue(value).Save(ctx)
	if err == nil && n == 0 {
		err = s.db.Setting.Create().SetID(settingKey).SetValue(value).Exec(ctx)
	}
	if err != nil {
		return fmt.Errorf("保存遥测设置失败: %w", err)
	}
	return nil
}

// normalizeTiers 校验层集合必须 ⊆ 七层，去重并按固定顺序输出。
func normalizeTiers(in []string) ([]string, error) {
	known := make(map[string]bool, len(payload.Tiers))
	for _, d := range payload.Tiers {
		known[d.Key] = true
	}
	seen := make(map[string]bool, len(in))
	for _, t := range in {
		if !known[t] {
			return nil, errors.New("未知遥测层：" + t)
		}
		seen[t] = true
	}
	out := make([]string, 0, len(seen))
	for _, d := range payload.Tiers {
		if seen[d.Key] {
			out = append(out, d.Key)
		}
	}
	return out, nil
}

// validateEndpoint 校验接收地址：空表示用默认地址；非空须为 http(s) 且禁云元数据地址。
func validateEndpoint(raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("接收地址必须是 http(s) 链接：" + raw)
	}
	if IsMetadataHost(u.Hostname()) {
		return errors.New("禁止配置云元数据地址：" + raw)
	}
	return nil
}

// IsMetadataHost 云元数据地址：链路本地段（含 169.254.169.254 与 fe80::/10）、阿里云 100.100.100.200、
// AWS IPv6 的 fd00:ec2::254 与 metadata.google.internal。
func IsMetadataHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "metadata.google.internal" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return addr.IsLinkLocalUnicast() || addr == netip.MustParseAddr("100.100.100.200") || addr == netip.MustParseAddr("fd00:ec2::254")
}

// generateSalt 生成 32 字节随机安装盐。
func generateSalt() ([]byte, error) {
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("生成安装盐失败: %w", err)
	}
	return salt, nil
}

// sealSalt 用 Vault 封装安装盐（base64 存进 Secret.Password）。
func (s *Store) sealSalt(salt []byte) ([]byte, error) {
	if s.vault == nil {
		return nil, ErrNoVault
	}
	sealed, err := s.vault.Seal(hostimport.Secret{Password: base64.StdEncoding.EncodeToString(salt)}, saltBinding)
	if err != nil {
		return nil, fmt.Errorf("封装安装盐失败: %w", err)
	}
	return sealed, nil
}

// openSalt 解开封装好的安装盐。
func (s *Store) openSalt(sealed []byte) ([]byte, error) {
	if s.vault == nil {
		return nil, ErrNoVault
	}
	sec, err := s.vault.Open(sealed, saltBinding)
	if err != nil {
		return nil, fmt.Errorf("解开安装盐失败: %w", err)
	}
	salt, err := base64.StdEncoding.DecodeString(sec.Password)
	if err != nil || len(salt) == 0 {
		return nil, errors.New("安装盐格式损坏")
	}
	return salt, nil
}

// Save 保存设置并返回最新视图。开启时首次生成 installId 与安装盐；关闭时允许保留层与地址。
func (s *Store) Save(ctx context.Context, u Update) (View, error) {
	if s.disabledByEnv && u.Enabled {
		return View{}, ErrLocked
	}
	tiers, err := normalizeTiers(u.Tiers)
	if err != nil {
		return View{}, err
	}
	if u.Enabled && len(tiers) == 0 {
		return View{}, errors.New("开启遥测至少勾选一层")
	}
	endpoint := strings.TrimSpace(u.Endpoint)
	if err := validateEndpoint(endpoint); err != nil {
		return View{}, err
	}
	if u.Enabled && s.effectiveEndpoint(Settings{Endpoint: endpoint}) == "" {
		return View{}, errors.New("开启遥测需要接收地址：填写接收地址或配置 TELEMETRY_ENDPOINT")
	}
	st, err := s.Load(ctx)
	if err != nil {
		return View{}, err
	}
	st.Enabled = u.Enabled
	st.Tiers = tiers
	st.Endpoint = endpoint
	st.ConsentVersion = consentVersion
	if u.Enabled {
		if st.InstallID == "" {
			st.InstallID = uuid.NewString()
		}
		if len(st.SaltSealed) == 0 {
			salt, err := generateSalt()
			if err != nil {
				return View{}, err
			}
			sealed, err := s.sealSalt(salt)
			if err != nil {
				return View{}, err
			}
			st.SaltSealed = sealed
		}
		if st.SaltVersion < 1 {
			st.SaltVersion = 1
		}
		st.GrantedAt = time.Now().UTC().Format(time.RFC3339)
		st.GrantedBy = strings.TrimSpace(u.Actor)
	}
	if err := s.writeSettings(ctx, st); err != nil {
		return View{}, err
	}
	return s.viewFrom(ctx, st)
}

// View 返回控制台视图：设置（不含盐）、是否可用、上传记录。
func (s *Store) View(ctx context.Context) (View, error) {
	st, err := s.Load(ctx)
	if err != nil {
		return View{}, err
	}
	return s.viewFrom(ctx, st)
}

func (s *Store) viewFrom(ctx context.Context, st Settings) (View, error) {
	v := View{
		Enabled:           st.Enabled,
		Tiers:             st.Tiers,
		Endpoint:          st.Endpoint,
		EffectiveEndpoint: s.effectiveEndpoint(st),
		InstallID:         st.InstallID,
		SaltVersion:       st.SaltVersion,
		ConsentVersion:    st.ConsentVersion,
		GrantedAt:         st.GrantedAt,
		GrantedBy:         st.GrantedBy,
		VaultAvailable:    s.vault != nil,
		LockedByEnv:       s.disabledByEnv,
		TierDefs:          payload.Tiers,
		DefaultEndpoint:   s.defaultEndpoint,
	}
	if v.Tiers == nil {
		v.Tiers = []string{}
	}
	uploads, err := s.uploads(ctx)
	if err != nil {
		return View{}, err
	}
	if len(uploads) > 0 {
		last := uploads[0]
		v.LastUpload = &last
		v.Uploads = uploads
	}
	return v, nil
}

// uploads 最近 20 条上传记录，按 sent_at 倒序；未注入 sqlDB 或表未建时返回空。
func (s *Store) uploads(ctx context.Context) ([]UploadRecord, error) {
	s.mu.RLock()
	db := s.sqlDB
	s.mu.RUnlock()
	if db == nil {
		return nil, nil
	}
	rows, err := db.QueryContext(ctx, `
SELECT batch_id::text, window_from::text, window_to::text, tiers, bytes, status, http_status, error, sent_at
FROM telemetry_uploads
ORDER BY sent_at DESC
LIMIT 20`)
	if err != nil {
		// 表尚未建（未迁移）时按无记录展示，不让设置页整体失败
		if strings.Contains(err.Error(), "telemetry_uploads") && strings.Contains(err.Error(), "does not exist") {
			return nil, nil
		}
		return nil, fmt.Errorf("读取遥测上传记录失败: %w", err)
	}
	defer rows.Close()
	out := make([]UploadRecord, 0, 20)
	for rows.Next() {
		var rec UploadRecord
		var tiersRaw string
		var sentAt time.Time
		if err := rows.Scan(&rec.BatchID, &rec.WindowFrom, &rec.WindowTo, &tiersRaw, &rec.Bytes, &rec.Status, &rec.HTTPStatus, &rec.Error, &sentAt); err != nil {
			return nil, fmt.Errorf("读取遥测上传记录失败: %w", err)
		}
		rec.Tiers = parseTextArray(tiersRaw)
		rec.SentAt = sentAt.UTC().Format(time.RFC3339)
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("读取遥测上传记录失败: %w", err)
	}
	return out, nil
}

// Forget 撤销：清空层、关闭、换新 installId、saltVersion+1、重新生成并封装盐、清 telemetry_uploads。
// 保留 consentVersion；返回旧 installId 与生效 endpoint 供调用方尽力通知接收端删除。
func (s *Store) Forget(ctx context.Context, actor string) (oldInstallID, endpoint string, view View, err error) {
	st, err := s.Load(ctx)
	if err != nil {
		return "", "", View{}, err
	}
	oldInstallID = st.InstallID
	endpoint = s.effectiveEndpoint(st)

	salt, err := generateSalt()
	if err != nil {
		return "", "", View{}, err
	}
	sealed, err := s.sealSalt(salt)
	if err != nil {
		return "", "", View{}, err
	}
	st.Enabled = false
	st.Tiers = []string{}
	st.InstallID = uuid.NewString()
	st.SaltVersion++
	if st.SaltVersion < 1 {
		st.SaltVersion = 1
	}
	st.SaltSealed = sealed
	if st.ConsentVersion < 1 {
		st.ConsentVersion = consentVersion
	}
	st.LastUploadAt = ""
	st.LastBatchID = ""
	st.LastStatus = ""
	st.LastError = ""
	if err := s.writeSettings(ctx, st); err != nil {
		return "", "", View{}, err
	}
	if err := s.clearUploads(ctx); err != nil {
		return "", "", View{}, err
	}
	v, err := s.viewFrom(ctx, st)
	if err != nil {
		return "", "", View{}, err
	}
	return oldInstallID, endpoint, v, nil
}

// clearUploads 清空上传历史表。
func (s *Store) clearUploads(ctx context.Context) error {
	s.mu.RLock()
	db := s.sqlDB
	s.mu.RUnlock()
	if db == nil {
		return nil
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM telemetry_uploads`); err != nil {
		return fmt.Errorf("清空遥测上传记录失败: %w", err)
	}
	return nil
}

// Salt 解开当前安装盐；未开启或从未保存返回 nil。
func (s *Store) Salt(ctx context.Context) ([]byte, error) {
	if s.db == nil && s.testSalt != nil {
		return append([]byte(nil), s.testSalt...), nil
	}
	st, err := s.Load(ctx)
	if err != nil {
		return nil, err
	}
	if !st.Enabled || len(st.SaltSealed) == 0 {
		return nil, nil
	}
	return s.openSalt(st.SaltSealed)
}

// attachDB 由 Service 注入只读/写 SQL 连接（用于 telemetry_uploads）。
func (s *Store) attachDB(db *sql.DB) {
	s.mu.Lock()
	s.sqlDB = db
	s.mu.Unlock()
}

// recordUpload 记录最近一次上传结果到 settings，供界面展示。
func (s *Store) recordUpload(ctx context.Context, rec UploadRecord) {
	if s.db == nil && s.testSettings != nil {
		s.testSettings.LastUploadAt = rec.SentAt
		s.testSettings.LastBatchID = rec.BatchID
		s.testSettings.LastStatus = rec.Status
		s.testSettings.LastError = rec.Error
		return
	}
	st, err := s.Load(ctx)
	if err != nil {
		slog.Warn("读取遥测设置失败，未记录最近上传结果", "err", err)
		return
	}
	st.LastUploadAt = rec.SentAt
	st.LastBatchID = rec.BatchID
	st.LastStatus = rec.Status
	st.LastError = rec.Error
	if err := s.writeSettings(ctx, st); err != nil {
		slog.Warn("记录最近上传结果失败", "err", err)
	}
}
