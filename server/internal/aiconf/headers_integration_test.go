//go:build integration

package aiconf

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"openxdr/server/internal/testdb"
)

func TestHeadersEncryptedPersistedAndReused(t *testing.T) {
	ctx, db := testdb.New(t)
	s := &Store{DB: db, Vault: newVault(t), Default: env}
	tenant, backup := "tenant-secret-1234", "backup-secret-5678"
	headers := []HeaderPatch{{Name: "X-Tenant", Value: &tenant}}
	providers := []ProviderPatch{{
		ID: "backup", Name: "备用", BaseURL: "https://backup/v1", Model: "m", Enabled: true,
		Headers: &[]HeaderPatch{{Name: "X-Backup", Value: &backup}},
	}}
	if err := s.Save(ctx, Patch{Headers: &headers, Providers: &providers}); err != nil {
		t.Fatal(err)
	}
	row := db.Setting.GetX(ctx, settingKey)
	for _, plain := range []string{tenant, backup} {
		if strings.Contains(string(row.Value), plain) {
			t.Fatalf("请求头值不应明文落库: %s", row.Value)
		}
	}
	v, err := s.View(ctx)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(v)
	for _, plain := range []string{tenant, backup} {
		if strings.Contains(string(out), plain) {
			t.Fatalf("视图泄露请求头值: %s", out)
		}
	}
	if len(v.Headers) != 1 || v.Headers[0].Name != "X-Tenant" || v.Headers[0].Hint != "1234" {
		t.Fatalf("主服务视图不对: %+v", v.Headers)
	}
	if len(v.Providers) != 1 || len(v.Providers[0].Headers) != 1 || v.Providers[0].Headers[0].Hint != "5678" {
		t.Fatalf("备用服务视图不对: %+v", v.Providers)
	}
	c := s.Get(ctx)
	if got := c.Headers.List(); len(got) != 1 || got[0].Value != tenant {
		t.Fatalf("生效配置请求头不对: %+v", got)
	}
	routes := c.Routes(false)
	if len(routes) != 1 || len(routes[0].Headers) != 1 || routes[0].Headers[0].Value != backup {
		t.Fatalf("Routes 未携带备用服务请求头: %+v", routes)
	}
	rc := c.RuntimeConfig()
	if len(rc.Headers) != 1 || rc.Headers[0].Value != tenant || len(rc.Providers) != 1 || len(rc.Providers[0].Headers) != 1 || rc.Providers[0].Headers[0].Value != backup {
		t.Fatalf("运行时配置未携带请求头: %+v", rc)
	}

	// 留空值沿用旧密文（名称大小写不敏感）
	headers = []HeaderPatch{{Name: "x-tenant"}}
	providers[0].Headers = &[]HeaderPatch{{Name: "x-backup"}}
	if err := s.Save(ctx, Patch{Headers: &headers, Providers: &providers}); err != nil {
		t.Fatal(err)
	}
	if got := s.Get(ctx).Headers.List(); len(got) != 1 || got[0].Name != "x-tenant" || got[0].Value != tenant {
		t.Fatalf("留空值应保留旧请求头: %+v", got)
	}
	if got := s.Get(ctx).Providers[0].Headers.List(); len(got) != 1 || got[0].Value != backup {
		t.Fatalf("备用服务留空值应保留旧请求头: %+v", got)
	}

	// 更新值后密文与提示随之更新
	newTenant := "tenant-new-9999"
	headers = []HeaderPatch{{Name: "X-Tenant", Value: &newTenant}}
	if err := s.Save(ctx, Patch{Headers: &headers}); err != nil {
		t.Fatal(err)
	}
	if got := s.Get(ctx).Headers.List()[0].Value; got != newTenant {
		t.Fatalf("更新后的值不对: %q", got)
	}

	// 换地址不能沿用旧请求头
	keep := []HeaderPatch{{Name: "X-Tenant"}}
	if err := s.Save(ctx, Patch{BaseURL: ptr("https://other/v1"), Headers: &keep}); !errors.Is(err, ErrHeaderReuse) {
		t.Fatalf("换地址保留旧请求头应拒绝: %v", err)
	}
	if err := s.Save(ctx, Patch{BaseURL: ptr("https://other/v1")}); !errors.Is(err, ErrHeaderReuse) {
		t.Fatalf("换地址未处理请求头应拒绝: %v", err)
	}
	retyped := []HeaderPatch{{Name: "X-Tenant", Value: ptr("other-tenant")}}
	if err := s.Save(ctx, Patch{BaseURL: ptr("https://other/v1"), Headers: &retyped}); err != nil {
		t.Fatalf("换地址重填请求头应成功: %v", err)
	}
	// 备用服务换地址同样要求重填或移除
	providers[0].BaseURL = "https://backup2/v1"
	providers[0].Headers = nil
	if err := s.Save(ctx, Patch{Providers: &providers}); !errors.Is(err, ErrHeaderReuse) {
		t.Fatalf("备用服务换地址未处理请求头应拒绝: %v", err)
	}
	providers[0].Headers = &[]HeaderPatch{{Name: "X-Backup"}}
	if err := s.Save(ctx, Patch{Providers: &providers}); !errors.Is(err, ErrHeaderReuse) {
		t.Fatalf("备用服务换地址沿用旧请求头应拒绝: %v", err)
	}
	providers[0].Headers = &[]HeaderPatch{{Name: "X-Backup", Value: ptr("new-backup")}}
	if err := s.Save(ctx, Patch{Providers: &providers}); err != nil {
		t.Fatalf("备用服务换地址重填请求头应成功: %v", err)
	}

	// 请求头密文存在但当前密钥解不开时，也不能借换地址把旧密文留给新地址
	if err := (&Store{DB: db}).Save(ctx, Patch{BaseURL: ptr("https://third/v1")}); !errors.Is(err, ErrHeaderReuse) {
		t.Fatalf("解不开旧请求头时换地址应拒绝: %v", err)
	}
	if got := s.Get(ctx).BaseURL; got != "https://other/v1" {
		t.Fatalf("被拒绝的保存不应改动地址: %q", got)
	}

	// 显式空列表清空；无 Vault 时清空允许，但设置新值拒绝
	if err := s.Save(ctx, Patch{Headers: &[]HeaderPatch{}}); err != nil {
		t.Fatal(err)
	}
	if got := s.Get(ctx).Headers.List(); len(got) != 0 {
		t.Fatalf("空列表应清空请求头: %+v", got)
	}
	noVault := &Store{DB: db}
	if err := noVault.Save(ctx, Patch{Headers: &[]HeaderPatch{{Name: "X-New", Value: ptr("v")}}}); !errors.Is(err, ErrNoVault) {
		t.Fatalf("无 Vault 保存请求头值应拒绝: %v", err)
	}
	if err := noVault.Save(ctx, Patch{Headers: &[]HeaderPatch{}}); err != nil {
		t.Fatalf("无 Vault 清空请求头应允许: %v", err)
	}
}

func TestHeadersAllowEmptyValue(t *testing.T) {
	ctx, db := testdb.New(t)
	s := &Store{DB: db, Vault: newVault(t), Default: env}
	empty := ""
	if err := s.Save(ctx, Patch{Headers: &[]HeaderPatch{{Name: "X-Empty", Value: &empty}}}); err != nil {
		t.Fatalf("保存空值请求头失败: %v", err)
	}
	if got := s.Get(ctx).Headers.List(); len(got) != 1 || got[0].Name != "X-Empty" || got[0].Value != "" {
		t.Fatalf("空值请求头未生效: %+v", got)
	}
	v, err := s.View(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Headers) != 1 || v.Headers[0].Name != "X-Empty" || v.Headers[0].Hint != "" {
		t.Fatalf("空值请求头视图不对: %+v", v.Headers)
	}
	// 留空沿用已保存的空值密文
	if err := s.Save(ctx, Patch{Headers: &[]HeaderPatch{{Name: "x-empty"}}}); err != nil {
		t.Fatalf("沿用已保存空值请求头失败: %v", err)
	}
	if got := s.Get(ctx).Headers.List(); len(got) != 1 || got[0].Name != "x-empty" || got[0].Value != "" {
		t.Fatalf("空值请求头未沿用: %+v", got)
	}
}

func TestHeadersDecryptFailureDropsMainAndDisablesProvider(t *testing.T) {
	ctx, db := testdb.New(t)
	s := &Store{DB: db, Vault: newVault(t), Default: env}
	headers := []HeaderPatch{{Name: "X-Tenant", Value: ptr("tenant-secret")}}
	providers := []ProviderPatch{{ID: "backup", Name: "备用", BaseURL: "https://backup/v1", Model: "m", Enabled: true,
		Headers: &[]HeaderPatch{{Name: "X-Backup", Value: ptr("backup-secret")}}}}
	if err := s.Save(ctx, Patch{Headers: &headers, Providers: &providers}); err != nil {
		t.Fatal(err)
	}
	rotated := &Store{DB: db, Vault: newVault(t), Default: env}
	if got := rotated.Get(ctx).Headers.List(); len(got) != 0 {
		t.Fatalf("主服务请求头解不开时应整体忽略: %+v", got)
	}
	if p := rotated.Get(ctx).Providers[0]; p.Enabled || len(p.Headers.List()) != 0 {
		t.Fatalf("备用服务请求头解不开时应停用: %+v", p)
	}
}
