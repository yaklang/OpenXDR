//go:build integration

package grpcsvc

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"openxdr/server/internal/testdb"
	"openxdr/server/pb"
)

// 主机资源指标随健康上报落到 assets.resources：坏样本只丢样本、健康照存；只存最新一份；停机保留后不再更新
func TestHealthResources(t *testing.T) {
	ctx, db := testdb.New(t)
	agentID := uuid.New()
	owner := db.Asset.Create().SetHostname("res-owner").SetAgentID(agentID).SetConfig(json.RawMessage(`{"collectResources":true}`)).SaveX(ctx)
	srv := &Server{DB: db}
	boot := uuid.NewString()
	var seq uint64
	report := func(resources string) {
		t.Helper()
		seq++
		h := collectorHealth{BootID: boot, Sequence: seq, ReportedUnixMs: time.Now().UnixMilli(), Capabilities: map[string]capability{}}
		raw, _ := json.Marshal(h)
		body := string(raw)
		if resources != "" {
			body = strings.TrimSuffix(body, "}") + `,"resources":` + resources + `}`
		}
		if _, err := srv.ReportHealth(ctx, &pb.HealthRequest{AgentId: agentID.String(), HealthJson: body}); err != nil {
			t.Fatal(err)
		}
	}
	res := func(sampled int64, avail int) string {
		return fmt.Sprintf(`{"sampledUnixMs":%d,"cpuPercent":5,"memTotalBytes":100,"memAvailableBytes":40,"swapTotalBytes":0,"swapUsedBytes":0,"uptimeSecs":9,"disks":[{"mount":"/","fs":"ext4","totalBytes":100,"availableBytes":%d}]}`, sampled, avail)
	}
	saved := func() map[string]any {
		t.Helper()
		a := db.Asset.GetX(ctx, owner.ID)
		if strings.Contains(string(a.CollectorHealth), "resources") {
			t.Fatalf("资源样本不应进 collector_health: %s", a.CollectorHealth)
		}
		var m map[string]any
		_ = json.Unmarshal(a.Resources, &m)
		return m
	}
	diskAvail := func(m map[string]any) float64 {
		return m["disks"].([]any)[0].(map[string]any)["availableBytes"].(float64)
	}

	now := time.Now().UnixMilli()
	report(res(now, 60))
	if m := saved(); m == nil || diskAvail(m) != 60 {
		t.Fatalf("样本未入库: %v", m)
	}
	// 坏样本：健康照常保存，库里的样本不动
	report(res(now+1000, 101))
	if m := saved(); diskAvail(m) != 60 || db.Asset.GetX(ctx, owner.ID).CollectorHealth == nil {
		t.Fatal("坏样本覆盖了旧样本")
	}
	var health map[string]any
	_ = json.Unmarshal(db.Asset.GetX(ctx, owner.ID).CollectorHealth, &health)
	if health["sequence"] != float64(seq) {
		t.Fatalf("坏样本连累了健康状态: %v", health["sequence"])
	}
	// 更旧的样本不覆盖新样本
	report(res(now-1000, 10))
	if diskAvail(saved()) != 60 {
		t.Fatal("旧样本覆盖新样本")
	}
	report(res(now+2000, 50))
	if diskAvail(saved()) != 50 {
		t.Fatal("新样本未更新")
	}
	// agent 时钟偏快存下了未来的样本，校正回来后的正常样本照样能覆盖，不会被拒到时钟追上为止
	report(res(time.Now().Add(8*time.Minute).UnixMilli(), 70))
	if diskAvail(saved()) != 70 {
		t.Fatal("时钟偏快的样本未入库")
	}
	now = time.Now().UnixMilli()
	report(res(now, 50))
	if diskAvail(saved()) != 50 {
		t.Fatal("时钟校正后的样本被未来样本挡住")
	}
	// agent 暂时不带 resources（样本过期、重连中）：旧样本保留，由 stale 体现过期
	report("")
	if diskAvail(saved()) != 50 {
		t.Fatal("没带样本时不应清掉旧样本")
	}
	// 采集配置关了：agent 重连前还按旧配置上报，也不再写入
	db.Asset.UpdateOneID(owner.ID).SetConfig(json.RawMessage(`{"collectResources":false}`)).ExecX(ctx)
	report(res(now+2500, 20))
	if diskAvail(saved()) != 50 {
		t.Fatal("采集配置关闭后仍在写入样本")
	}
	db.Asset.UpdateOneID(owner.ID).SetConfig(json.RawMessage(`{"collectResources":true}`)).ExecX(ctx)
	db.Asset.UpdateOneID(owner.ID).SetParkedAt(time.Now()).ExecX(ctx)
	report(res(now+3000, 30))
	if diskAvail(saved()) != 50 {
		t.Fatal("停机保留后仍在更新样本")
	}
}
