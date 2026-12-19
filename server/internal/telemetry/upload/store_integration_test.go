//go:build integration

package upload

import (
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"

	"openxdr/server/internal/hostimport"
	"openxdr/server/internal/telemetry/payload"
	"openxdr/server/internal/testdb"
)

const testVaultKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

func openTestSQL(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", os.Getenv("INTEGRATION_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func testVault(t *testing.T) *hostimport.Vault {
	t.Helper()
	v, err := hostimport.NewVault(testVaultKey)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestStoreSaveLoadSaltForget(t *testing.T) {
	ctx, client := testdb.New(t)
	sqlDB := openTestSQL(t)
	if err := EnsureSchema(ctx, sqlDB); err != nil {
		t.Fatal(err)
	}
	vault := testVault(t)

	// 无 Vault：开启返回 ErrNoVault
	noVault := NewStore(client, nil, testEndpoint, false)
	if _, err := noVault.Save(ctx, Update{Enabled: true, Tiers: []string{"profile"}, Actor: "admin"}); !errors.Is(err, ErrNoVault) {
		t.Fatalf("无 Vault 开启应返回 ErrNoVault，得到 %v", err)
	}
	v, err := noVault.View(ctx)
	if err != nil || v.VaultAvailable || v.Enabled {
		t.Fatalf("无 Vault 视图应默认关闭且 vaultAvailable=false: %+v %v", v, err)
	}

	// 环境变量锁定：开启返回 ErrLocked，View.LockedByEnv=true
	locked := NewStore(client, vault, testEndpoint, true)
	lv, err := locked.View(ctx)
	if err != nil || !lv.LockedByEnv {
		t.Fatalf("锁定视图不对: %+v %v", lv, err)
	}
	if _, err := locked.Save(ctx, Update{Enabled: true, Tiers: []string{"profile"}, Actor: "admin"}); !errors.Is(err, ErrLocked) {
		t.Fatalf("锁定时应返回 ErrLocked，得到 %v", err)
	}

	// 不内置接收地址：没有 TELEMETRY_ENDPOINT 也没填地址时不能开启
	noEndpoint := NewStore(client, vault, "", false)
	if _, err := noEndpoint.Save(ctx, Update{Enabled: true, Tiers: []string{"profile"}, Actor: "admin"}); err == nil || !strings.HasPrefix(err.Error(), "开启遥测") {
		t.Fatalf("没有接收地址时应拒绝开启，得到 %v", err)
	}
	if v, err := noEndpoint.View(ctx); err != nil || v.Enabled {
		t.Fatalf("拒绝开启后不应落库为开启: %+v %v", v, err)
	}

	store := NewStore(client, vault, testEndpoint, false)
	svc := NewService(store, sqlDB, testSources())
	_ = svc

	// 首次开启：生成 installId、盐、saltVersion=1、同意字段
	v, err = store.Save(ctx, Update{Enabled: true, Tiers: []string{"detection", "profile"}, Endpoint: "https://custom.example/v1/batches", Actor: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if !v.Enabled || v.InstallID == "" || v.SaltVersion != 1 || v.ConsentVersion != 1 ||
		v.GrantedBy != "alice" || v.GrantedAt == "" || v.EffectiveEndpoint != "https://custom.example/v1/batches" {
		t.Fatalf("保存后视图不对: %+v", v)
	}
	if strings.Join(v.Tiers, ",") != "profile,detection" {
		t.Fatalf("层应按固定顺序: %v", v.Tiers)
	}
	if len(v.TierDefs) != len(payload.Tiers) || v.DefaultEndpoint != testEndpoint {
		t.Fatalf("视图应含层定义与默认地址: %+v", v)
	}
	installID := v.InstallID

	// TELEMETRY_DISABLED=true：库里开着也按关闭读出，后台与立即上传都不会发
	if st, err := NewStore(client, vault, testEndpoint, true).Load(ctx); err != nil || st.Enabled {
		t.Fatalf("环境变量锁定时应按关闭处理: %+v %v", st, err)
	}

	// Salt 能解开且 32 字节
	salt, err := store.Salt(ctx)
	if err != nil || len(salt) != 32 {
		t.Fatalf("Salt 应返回 32 字节: len=%d err=%v", len(salt), err)
	}

	// 关闭再开：installId 与盐保持不变
	if _, err := store.Save(ctx, Update{Enabled: false, Tiers: []string{"profile"}, Actor: "alice"}); err != nil {
		t.Fatal(err)
	}
	v, err = store.Save(ctx, Update{Enabled: true, Tiers: []string{"profile"}, Actor: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if v.InstallID != installID || v.SaltVersion != 1 {
		t.Fatalf("重新开启应保留 installId 与盐版本: %+v", v)
	}
	salt2, err := store.Salt(ctx)
	if err != nil || string(salt2) != string(salt) {
		t.Fatalf("重新开启盐应不变: %v", err)
	}

	// 开启但未勾选层应报错；非法层/地址应报错
	if _, err := store.Save(ctx, Update{Enabled: true, Tiers: nil, Actor: "alice"}); err == nil {
		t.Fatal("开启无层应报错")
	}
	if _, err := store.Save(ctx, Update{Enabled: true, Tiers: []string{"bogus"}, Actor: "alice"}); err == nil {
		t.Fatal("未知层应报错")
	}
	if _, err := store.Save(ctx, Update{Enabled: true, Tiers: []string{"profile"}, Endpoint: "http://169.254.169.254/x", Actor: "alice"}); err == nil {
		t.Fatal("云元数据地址应报错")
	}

	// 记录一条上传后 View.Uploads/LastUpload 可见
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO telemetry_uploads (batch_id, window_from, window_to, tiers, payload_sha256, bytes, status, http_status, error)
VALUES ('6d1e4a2c-1b2c-4d5e-8f90-123456789abc', '2026-12-16', '2026-12-16', $1, 'abc', 123, 'sent', 202, '')`, []string{"profile"}); err != nil {
		t.Fatal(err)
	}
	v, err = store.View(ctx)
	if err != nil || v.LastUpload == nil || v.LastUpload.BatchID != "6d1e4a2c-1b2c-4d5e-8f90-123456789abc" || len(v.Uploads) != 1 {
		t.Fatalf("视图应带最近上传记录: %+v %v", v.LastUpload, err)
	}

	// Forget：换 installId、saltVersion+1、关闭、清空层与上传表、保留 consentVersion、盐轮换
	oldID, endpoint, fv, err := store.Forget(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if oldID != installID || endpoint != testEndpoint {
		t.Fatalf("Forget 应返回旧 installId 与生效 endpoint: %q %q", oldID, endpoint)
	}
	if fv.Enabled || len(fv.Tiers) != 0 || fv.InstallID == installID || fv.InstallID == "" || fv.SaltVersion != 2 {
		t.Fatalf("Forget 后视图不对: %+v", fv)
	}
	if fv.ConsentVersion != 1 {
		t.Fatalf("Forget 应保留 consentVersion: %d", fv.ConsentVersion)
	}
	salt3, err := store.Salt(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if salt3 != nil {
		t.Fatalf("Forget 后未开启，Salt 应返回 nil: %v", salt3)
	}
	// 重新开启后盐已轮换
	v, err = store.Save(ctx, Update{Enabled: true, Tiers: []string{"profile"}, Actor: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	salt4, err := store.Salt(ctx)
	if err != nil || len(salt4) != 32 || string(salt4) == string(salt) {
		t.Fatalf("Forget 后应轮换盐: err=%v len=%d", err, len(salt4))
	}
	if v.SaltVersion != 2 || v.InstallID == installID {
		t.Fatalf("重新开启应沿用新 installId 与 saltVersion=2: %+v", v)
	}
	var uploads int
	if err := sqlDB.QueryRowContext(ctx, `SELECT count(*) FROM telemetry_uploads`).Scan(&uploads); err != nil || uploads != 0 {
		t.Fatalf("Forget 应清空 telemetry_uploads: %d %v", uploads, err)
	}
}

func TestStoreDefaultViewWithoutRow(t *testing.T) {
	ctx, client := testdb.New(t)
	sqlDB := openTestSQL(t)
	if err := EnsureSchema(ctx, sqlDB); err != nil {
		t.Fatal(err)
	}
	store := NewStore(client, testVault(t), testEndpoint, false)
	store.attachDB(sqlDB)
	v, err := store.View(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if v.Enabled || v.InstallID != "" || v.SaltVersion != 0 || len(v.Uploads) != 0 || v.LastUpload != nil ||
		v.EffectiveEndpoint != testEndpoint || !v.VaultAvailable || v.LockedByEnv {
		t.Fatalf("默认视图不对: %+v", v)
	}
	salt, err := store.Salt(ctx)
	if err != nil || salt != nil {
		t.Fatalf("从未保存时 Salt 应返回 nil: %v %v", salt, err)
	}
}

func TestUploadWritesTelemetryUploads(t *testing.T) {
	ctx, client := testdb.New(t)
	sqlDB := openTestSQL(t)
	if err := EnsureSchema(ctx, sqlDB); err != nil {
		t.Fatal(err)
	}
	store := NewStore(client, testVault(t), testEndpoint, false)
	svc := NewService(store, sqlDB, testSources())
	if _, err := store.Save(ctx, Update{Enabled: true, Tiers: []string{"profile"}, Actor: "admin"}); err != nil {
		t.Fatal(err)
	}
	p := sampleValidPayload()
	rec, err := svc.Upload(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Status != "failed" { // 测试地址拒绝连接，应记录失败
		t.Fatalf("默认地址不可达应记 failed: %+v", rec)
	}
	var status string
	var httpStatus int
	var tiersRaw string
	var bytes int64
	if err := sqlDB.QueryRowContext(ctx, `SELECT status, http_status, tiers::text, bytes FROM telemetry_uploads WHERE batch_id = $1`, p.BatchID).
		Scan(&status, &httpStatus, &tiersRaw, &bytes); err != nil {
		t.Fatalf("telemetry_uploads 应写入记录: %v", err)
	}
	tiers := parseTextArray(tiersRaw)
	if status != "failed" || bytes != rec.Bytes || len(tiers) != 1 || tiers[0] != "profile" {
		t.Fatalf("上传记录不符: %s %d %v %d", status, httpStatus, tiers, bytes)
	}
	// 重复上传同一 batchId 幂等更新（不报主键冲突）
	rec2, err := svc.Upload(ctx, p)
	if err != nil || rec2.BatchID != p.BatchID {
		t.Fatalf("重复批次应可落库: %v %v", rec2, err)
	}
	var n int
	if err := sqlDB.QueryRowContext(ctx, `SELECT count(*) FROM telemetry_uploads WHERE batch_id = $1`, p.BatchID).Scan(&n); err != nil || n != 1 {
		t.Fatalf("同 batchId 应只有一行: %d %v", n, err)
	}
	// 记录写回 settings 最近上传字段
	st, err := store.Load(ctx)
	if err != nil || st.LastBatchID != p.BatchID || st.LastStatus != "failed" {
		t.Fatalf("settings 应记录最近上传结果: %+v %v", st, err)
	}
}
