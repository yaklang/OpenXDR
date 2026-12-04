package api

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"openxdr/server/ent"
)

func TestToContactViewPIIFilter(t *testing.T) {
	email := "ops@example.com"
	phone := "13800138000"
	org := "Platform"
	c := &ent.Contact{
		ID:      uuid.New(),
		GroupID: uuid.New(),
		Name:    "Alice",
		Email:   &email,
		Phone:   &phone,
		Org:     &org,
	}

	vNoPII := toContactView(c, false, 3)
	if vNoPII.Email != nil || vNoPII.Phone != nil {
		t.Fatalf("viewer 不应拿到邮箱与电话: %+v", vNoPII)
	}
	if vNoPII.Name != "Alice" || vNoPII.Org == nil || *vNoPII.Org != "Platform" || vNoPII.AssetCount != 3 {
		t.Fatalf("非敏感字段应保留: %+v", vNoPII)
	}

	vWithPII := toContactView(c, true, 3)
	if vWithPII.Email == nil || *vWithPII.Email != email || vWithPII.Phone == nil || *vWithPII.Phone != phone {
		t.Fatalf("analyst/admin 应拿到完整联系方式: %+v", vWithPII)
	}
}

func TestContactRequestNameLength(t *testing.T) {
	for _, tc := range []struct {
		name  string
		count int
		valid bool
	}{
		{"多字节姓名达到字符上限", 64, true},
		{"多字节姓名超过字符上限", 65, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name := strings.Repeat("名", tc.count)
			r := httptest.NewRequest("POST", "/api/contacts", strings.NewReader(`{"name":" `+name+` "}`))
			w := httptest.NewRecorder()
			var input contactBody
			if ok := input.decode(w, r); ok != tc.valid || input.Name != name || (!ok && w.Code != 400) {
				t.Fatalf("解码 %d 字姓名结果 %v，HTTP %d", tc.count, ok, w.Code)
			}
		})
	}
}
