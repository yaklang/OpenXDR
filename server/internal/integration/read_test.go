package integration

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"openxdr/server/ent"
)

// 资产 DTO 白名单带 resources：没有样本时为 null，有样本时平铺样本字段并由 server 算 stale
func TestAssetDTOResources(t *testing.T) {
	now := time.Now()
	a := &ent.Asset{ID: uuid.New(), Hostname: "h"}
	out, _ := json.Marshal(assetDTO(a, now))
	if !strings.Contains(string(out), `"resources":null`) {
		t.Fatalf("没有样本时应为 null: %s", out)
	}
	a.Resources = json.RawMessage(`{"sampledUnixMs":` + strconv.FormatInt(now.Add(-6*time.Minute).UnixMilli(), 10) + `,"memTotalBytes":2,"memAvailableBytes":1,"swapTotalBytes":0,"swapUsedBytes":0,"uptimeSecs":1,"disks":[]}`)
	out, _ = json.Marshal(assetDTO(a, now))
	if !strings.Contains(string(out), `"resources":{"sampledUnixMs":`) || !strings.Contains(string(out), `"stale":true`) || strings.Contains(string(out), "load1") {
		t.Fatalf("样本视图错误: %s", out)
	}
}
