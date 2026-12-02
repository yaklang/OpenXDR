package decoy

import (
	"context"
	"testing"
)

func TestStoreValidateAndEnvLock(t *testing.T) {
	if err := (&Store{EnvOn: ""}).Validate(); err != nil {
		t.Fatalf("空值应合法: %v", err)
	}
	if err := (&Store{EnvOn: "true"}).Validate(); err != nil {
		t.Fatalf("true 应合法: %v", err)
	}
	if err := (&Store{EnvOn: "false"}).Validate(); err != nil {
		t.Fatalf("false 应合法: %v", err)
	}
	if err := (&Store{EnvOn: "yes"}).Validate(); err == nil {
		t.Fatal("非法值 yes 应拒绝")
	}

	ctx := context.Background()
	if v, err := (&Store{}).Load(ctx); err != nil || v.Enabled || v.Locked {
		t.Fatalf("默认应关闭且未锁定，got %+v err=%v", v, err)
	}
	if v, err := (&Store{EnvOn: "true"}).Load(ctx); err != nil || !v.Enabled || !v.Locked {
		t.Fatalf("EnvOn=true 应开启且锁定，got %+v err=%v", v, err)
	}
	if v, err := (&Store{EnvOn: "false"}).Load(ctx); err != nil || v.Enabled || !v.Locked {
		t.Fatalf("EnvOn=false 应关闭且锁定，got %+v err=%v", v, err)
	}
	if !((*Store)(nil)).Enabled(ctx) {
		t.Fatal("nil Store 应视为启用以兼容未接线单测")
	}
}
