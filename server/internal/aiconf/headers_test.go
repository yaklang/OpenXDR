package aiconf

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"openxdr/server/internal/hostimport"
	"openxdr/server/internal/modelroute"
)

func headerSecret(t *testing.T, v *hostimport.Vault, binding, plain string) *secret {
	t.Helper()
	sealed, err := v.Seal(hostimport.Secret{Password: plain}, binding)
	if err != nil {
		t.Fatal(err)
	}
	return &secret{Sealed: sealed, Hint: tail(plain)}
}

func TestHeaderPatchCheck(t *testing.T) {
	ok := []Patch{
		{Headers: &[]HeaderPatch{}},
		{Headers: &[]HeaderPatch{{Name: "X-Tenant", Value: ptr("tenant-a")}, {Name: "x_custom.header", Value: ptr("Bearer abc")}}},
		{Headers: &[]HeaderPatch{{Name: "X-Empty", Value: ptr("")}}},
		{Headers: &[]HeaderPatch{{Name: "X-Tenant"}}},
	}
	for i, p := range ok {
		if err := p.Check(); err != nil {
			t.Errorf("ok[%d] 应通过: %v", i, err)
		}
	}
	longName := strings.Repeat("X", MaxHeaderNameLen+1)
	longValue := strings.Repeat("v", MaxHeaderValueLen+1)
	tooMany := make([]HeaderPatch, MaxHeaders+1)
	for i := range tooMany {
		tooMany[i] = HeaderPatch{Name: "X-H" + string(rune('A'+i)), Value: ptr("v")}
	}
	bad := map[string]Patch{
		"空名称":          {Headers: &[]HeaderPatch{{Value: ptr("v")}}},
		"含空格":          {Headers: &[]HeaderPatch{{Name: "Bad Name", Value: ptr("v")}}},
		"含冒号":          {Headers: &[]HeaderPatch{{Name: "X:Bad", Value: ptr("v")}}},
		"含换行":          {Headers: &[]HeaderPatch{{Name: "X-Bad\n", Value: ptr("v")}}},
		"名称超长":         {Headers: &[]HeaderPatch{{Name: longName, Value: ptr("v")}}},
		"保留鉴权头":        {Headers: &[]HeaderPatch{{Name: "Authorization", Value: ptr("x")}}},
		"保留内容类型":       {Headers: &[]HeaderPatch{{Name: "content-type", Value: ptr("x")}}},
		"保留 Host":      {Headers: &[]HeaderPatch{{Name: "Host", Value: ptr("x")}}},
		"保留 x-api-key": {Headers: &[]HeaderPatch{{Name: "X-API-Key", Value: ptr("x")}}},
		"保留平台头":        {Headers: &[]HeaderPatch{{Name: "x-opencode-session", Value: ptr("x")}}},
		"重复名称":         {Headers: &[]HeaderPatch{{Name: "X-A", Value: ptr("1")}, {Name: "x-a", Value: ptr("2")}}},
		"值前空格":         {Headers: &[]HeaderPatch{{Name: "X-A", Value: ptr(" abc")}}},
		"值后空格":         {Headers: &[]HeaderPatch{{Name: "X-A", Value: ptr("abc ")}}},
		"值含换行":         {Headers: &[]HeaderPatch{{Name: "X-A", Value: ptr("a\nb")}}},
		"值含制表符":        {Headers: &[]HeaderPatch{{Name: "X-A", Value: ptr("a\tb")}}},
		"值非 ASCII":     {Headers: &[]HeaderPatch{{Name: "X-A", Value: ptr("中文")}}},
		"值超长":          {Headers: &[]HeaderPatch{{Name: "X-A", Value: ptr(longValue)}}},
		"数量超限":         {Headers: &tooMany},
	}
	for name, p := range bad {
		if err := p.Check(); err == nil {
			t.Errorf("%s 应被拒绝", name)
		}
	}
}

func TestOpenHeadersBindingAndTamper(t *testing.T) {
	v := newVault(t)
	s := &Store{Vault: v}
	raw := []headerStored{{Name: "X-Tenant", Value: headerSecret(t, v, mainHeaderBinding("x-tenant"), "tenant-secret-1234")}}
	got := s.merge(stored{Headers: &raw})
	if list := got.Headers.List(); len(list) != 1 || list[0].Name != "X-Tenant" || list[0].Value != "tenant-secret-1234" {
		t.Fatalf("应解密请求头: %+v", list)
	}
	// 大小写不影响的 AD 绑定：保存时保存原始大小写，读取应按小写名称解开
	if list := headerViews(got.Headers); len(list) != 1 || list[0].Hint != "1234" {
		t.Fatalf("视图应只给末四位: %+v", list)
	}

	// 字段绑定：主服务密文挪到备用服务或另一个头名解不开
	wrong := &Store{Vault: v}
	if set, ok := wrong.openHeaders(raw, func(string) string { return providerHeaderBinding("p1", "x-tenant") }); ok || len(set.List()) != 0 {
		t.Fatal("跨作用域密文不应解开")
	}
	// 任意一项损坏都整体忽略，不发送残缺请求头
	tampered := headerSecret(t, v, mainHeaderBinding("x-bad"), "bad-value")
	tampered.Sealed[len(tampered.Sealed)-1] ^= 1
	bad := []headerStored{{Name: "X-Good", Value: raw[0].Value}, {Name: "X-Bad", Value: tampered}}
	if got := s.merge(stored{Headers: &bad}); len(got.Headers.List()) != 0 {
		t.Fatalf("损坏的请求头集合应整体忽略: %+v", got.Headers)
	}
	// 备用服务解密失败停用整个服务
	providers := []providerStored{{ID: "p1", Name: "p1", BaseURL: "https://p1/v1", Enabled: true, Model: "m", Headers: []headerStored{{Name: "X-Tenant", Value: tampered}}}}
	if got := s.providerConfig(providers); got[0].Enabled || len(got[0].Headers.List()) != 0 {
		t.Fatalf("备用服务请求头损坏应停用: %+v", got[0])
	}
}

func TestHeaderPreviewAndReuse(t *testing.T) {
	saved := HeaderSet{0: modelroute.Header{Name: "X-Tenant", Value: "tenant-secret"}}
	s := &Store{Default: env}
	s.cached = env
	s.cached.BaseURL = "https://console/v1"
	s.cached.Headers = saved
	s.at = time.Now()
	ctx := t.Context()

	keep, err := s.Preview(ctx, Patch{Headers: &[]HeaderPatch{{Name: "x-tenant"}}})
	if err != nil {
		t.Fatal(err)
	}
	if list := keep.Headers.List(); len(list) != 1 || list[0].Name != "x-tenant" || list[0].Value != "tenant-secret" {
		t.Fatalf("留空应沿用旧值: %+v", list)
	}
	changed, err := s.Preview(ctx, Patch{Headers: &[]HeaderPatch{{Name: "X-Tenant", Value: ptr("new-secret")}, {Name: "X-New", Value: ptr("v")}}})
	if err != nil || len(changed.Headers.List()) != 2 || changed.Headers.List()[0].Value != "new-secret" || changed.Headers.List()[1].Name != "X-New" {
		t.Fatalf("替换请求头失败: %+v %v", changed.Headers, err)
	}
	empty := ""
	withEmpty, err := s.Preview(ctx, Patch{Headers: &[]HeaderPatch{{Name: "X-Empty", Value: &empty}}})
	if err != nil || len(withEmpty.Headers.List()) != 1 || withEmpty.Headers.List()[0].Name != "X-Empty" || withEmpty.Headers.List()[0].Value != "" {
		t.Fatalf("空值请求头应允许: %+v %v", withEmpty.Headers, err)
	}
	cleared, err := s.Preview(ctx, Patch{Headers: &[]HeaderPatch{}})
	if err != nil || len(cleared.Headers.List()) != 0 {
		t.Fatalf("空列表应清除: %+v %v", cleared.Headers, err)
	}
	if _, err := s.Preview(ctx, Patch{Headers: &[]HeaderPatch{{Name: "X-Missing"}}}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("没有已保存值却留空应拒绝: %v", err)
	}
	// 换地址不能把旧请求头带过去；显式重填或清空才放行
	if _, err := s.Preview(ctx, Patch{BaseURL: ptr("https://new/v1")}); !errors.Is(err, ErrHeaderReuse) {
		t.Fatalf("换地址沿用旧请求头应拒绝: %v", err)
	}
	if _, err := s.Preview(ctx, Patch{BaseURL: ptr("https://new/v1"), Headers: &[]HeaderPatch{{Name: "X-Tenant"}}}); !errors.Is(err, ErrHeaderReuse) {
		t.Fatalf("换地址保留旧请求头应拒绝: %v", err)
	}
	if c, err := s.Preview(ctx, Patch{BaseURL: ptr("https://new/v1"), Headers: &[]HeaderPatch{{Name: "X-Tenant", Value: ptr("new-secret")}}}); err != nil || c.Headers.List()[0].Value != "new-secret" {
		t.Fatalf("换地址并重填请求头应放行: %+v %v", c.Headers, err)
	}
	if c, err := s.Preview(ctx, Patch{BaseURL: ptr("https://new/v1"), Headers: &[]HeaderPatch{}}); err != nil || len(c.Headers.List()) != 0 {
		t.Fatalf("换地址并移除请求头应放行: %+v %v", c.Headers, err)
	}

	// 备用服务同样约束；地址不变时可留空沿用
	old := Provider{ID: "p1", Name: "p1", BaseURL: "https://p1/v1", Model: "m", Enabled: true, Headers: HeaderSet{0: modelroute.Header{Name: "X-Backup", Value: "backup-secret"}}}
	s.cached.Providers[0] = old
	s.at = time.Now()
	same := []ProviderPatch{{ID: "p1", Name: "p1", BaseURL: "https://p1/v1", Model: "m", Enabled: true, Headers: &[]HeaderPatch{{Name: "X-Backup"}}}}
	if c, err := s.Preview(ctx, Patch{Providers: &same}); err != nil || c.Providers[0].Headers.List()[0].Value != "backup-secret" {
		t.Fatalf("备用服务留空应沿用: %+v %v", c.Providers[0].Headers, err)
	}
	changedURL := []ProviderPatch{{ID: "p1", Name: "p1", BaseURL: "https://p2/v1", Model: "m", Enabled: true}}
	if _, err := s.Preview(ctx, Patch{Providers: &changedURL}); !errors.Is(err, ErrHeaderReuse) {
		t.Fatalf("备用服务换地址未处理请求头应拒绝: %v", err)
	}
	changedURL[0].Headers = &[]HeaderPatch{{Name: "X-Backup"}}
	if _, err := s.Preview(ctx, Patch{Providers: &changedURL}); !errors.Is(err, ErrHeaderReuse) {
		t.Fatalf("备用服务换地址保留旧请求头应拒绝: %v", err)
	}
	changedURL[0].Headers = &[]HeaderPatch{{Name: "X-Backup", Value: ptr("new-backup")}}
	if c, err := s.Preview(ctx, Patch{Providers: &changedURL}); err != nil || c.Providers[0].Headers.List()[0].Value != "new-backup" {
		t.Fatalf("备用服务换地址并重填应放行: %+v %v", c.Providers[0].Headers, err)
	}
	changedURL[0].Headers = &[]HeaderPatch{}
	if c, err := s.Preview(ctx, Patch{Providers: &changedURL}); err != nil || len(c.Providers[0].Headers.List()) != 0 {
		t.Fatalf("备用服务换地址并清空应放行: %+v %v", c.Providers[0].Headers, err)
	}
}

func TestRoutesIncludeHeaders(t *testing.T) {
	c := Config{Providers: [4]Provider{{ID: "p1", BaseURL: "https://p1/v1", Model: "m", Enabled: true, Headers: HeaderSet{0: modelroute.Header{Name: "X-Tenant", Value: "t1"}}}}}
	routes := c.Routes(false)
	if len(routes) != 1 || len(routes[0].Headers) != 1 || routes[0].Headers[0].Name != "X-Tenant" || routes[0].Headers[0].Value != "t1" {
		t.Fatalf("Routes 应携带请求头: %+v", routes)
	}
}

func TestModelsDiscoverySendsCustomHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" || r.Header.Get("X-Tenant") != "tenant-a" {
			http.Error(w, "missing header", http.StatusBadRequest)
			return
		}
		if r.Header.Get("Authorization") != "Bearer secret" {
			http.Error(w, "bad auth", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"data":[{"id":"m1"}]}`))
	}))
	defer srv.Close()
	c := Config{BaseURL: srv.URL + "/v1", APIKey: "secret", Headers: HeaderSet{0: modelroute.Header{Name: "X-Tenant", Value: "tenant-a"}}}
	models, err := Models(context.Background(), c)
	if err != nil || len(models) != 1 || models[0] != "m1" {
		t.Fatalf("模型列表请求未携带自定义请求头: %v %v", models, err)
	}

	// Anthropic 协议下自定义 anthropic-version 优先于默认值
	anth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-api-key") != "ak" || r.Header.Get("anthropic-version") != "2024-01-01" || r.Header.Get("X-Tenant") != "tenant-a" {
			http.Error(w, "bad headers", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(`{"data":[{"id":"claude"}]}`))
	}))
	defer anth.Close()
	c = Config{BaseURL: anth.URL, Protocol: ProtocolAnthropicMessages, APIKey: "ak", Headers: HeaderSet{
		0: modelroute.Header{Name: "X-Tenant", Value: "tenant-a"},
		1: modelroute.Header{Name: "anthropic-version", Value: "2024-01-01"},
	}}
	if models, err := Models(context.Background(), c); err != nil || len(models) != 1 || models[0] != "claude" {
		t.Fatalf("Anthropic 请求头合并不对: %v %v", models, err)
	}
}
