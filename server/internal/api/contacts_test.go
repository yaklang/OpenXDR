package api

import (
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
