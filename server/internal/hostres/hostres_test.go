package hostres

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func sample(now int64, extra string) string {
	return fmt.Sprintf(`{"sampledUnixMs":%d,"cpuPercent":12.5,"load1":0.42,"load5":0.3,"load15":0.25,`+
		`"memTotalBytes":8000,"memAvailableBytes":3000,"swapTotalBytes":100,"swapUsedBytes":0,"uptimeSecs":3600,`+
		`"disks":[{"mount":"/","fs":"ext4","totalBytes":1000,"availableBytes":1000}]%s}`, now, extra)
}

func TestParse(t *testing.T) {
	now := time.Now().UnixMilli()
	s, err := Parse(json.RawMessage(sample(now, "")), now)
	if err != nil || s == nil || *s.CPUPercent != 12.5 || len(s.Disks) != 1 || s.Disks[0].Mount != "/" {
		t.Fatalf("合法样本被拒: %+v %v", s, err)
	}
	// Windows：没有负载、首个样本没有 CPU、盘符挂载点；省略的字段落库也省略，不变成 0
	win := fmt.Sprintf(`{"sampledUnixMs":%d,"memTotalBytes":1,"memAvailableBytes":1,"swapTotalBytes":0,"swapUsedBytes":0,"uptimeSecs":1,"disks":[{"mount":"C:\\","fs":"NTFS","totalBytes":2,"availableBytes":1}]}`, now)
	s, err = Parse(json.RawMessage(win), now)
	if err != nil || s.Load1 != nil || s.CPUPercent != nil {
		t.Fatalf("Windows 样本: %+v %v", s, err)
	}
	if out, _ := json.Marshal(s); strings.Contains(string(out), "load1") || strings.Contains(string(out), "cpuPercent") {
		t.Fatalf("省略的字段不应写出: %s", out)
	}
	for _, absent := range []string{"", "null"} {
		if s, err := Parse(json.RawMessage(absent), now); s != nil || err != nil {
			t.Fatalf("没带样本应返回 nil: %q", absent)
		}
	}
	if s, err := Parse(json.RawMessage(fmt.Sprintf(`{"sampledUnixMs":%d}`, now)), now); err != nil || s.Disks == nil {
		t.Fatalf("没有磁盘时应为空数组: %+v %v", s, err)
	}
	// 偏差边界：正好 10 分钟放行
	if _, err := Parse(json.RawMessage(sample(now-10*60*1000, "")), now); err != nil {
		t.Fatalf("10 分钟偏差应放行: %v", err)
	}
	disks := func(n int) string {
		items := make([]string, n)
		for i := range items {
			items[i] = fmt.Sprintf(`{"mount":"/m%d","fs":"xfs","totalBytes":1,"availableBytes":0}`, i)
		}
		return strings.Join(items, ",")
	}
	if _, err := Parse(json.RawMessage(strings.Replace(sample(now, ""), `{"mount":"/","fs":"ext4","totalBytes":1000,"availableBytes":1000}`, disks(64), 1)), now); err != nil {
		t.Fatalf("64 项磁盘应放行: %v", err)
	}
	disk := func(mount, fs string, total, avail int64) string {
		m, _ := json.Marshal(mount)
		f, _ := json.Marshal(fs)
		return strings.Replace(sample(now, ""), `{"mount":"/","fs":"ext4","totalBytes":1000,"availableBytes":1000}`,
			fmt.Sprintf(`{"mount":%s,"fs":%s,"totalBytes":%d,"availableBytes":%d}`, m, f, total, avail), 1)
	}
	if _, err := Parse(json.RawMessage(disk(strings.Repeat("长", 170), strings.Repeat("f", 32), 1, 1)), now); err != nil {
		t.Fatalf("长度上限内应放行: %v", err)
	}
	for name, bad := range map[string]string{
		"负数":            strings.Replace(sample(now, ""), `"swapUsedBytes":0`, `"swapUsedBytes":-1`, 1),
		"内存可用大于总量":      strings.Replace(sample(now, ""), `"memAvailableBytes":3000`, `"memAvailableBytes":8001`, 1),
		"交换区已用大于总量":     strings.Replace(sample(now, ""), `"swapUsedBytes":0`, `"swapUsedBytes":101`, 1),
		"cpu 超 100":     strings.Replace(sample(now, ""), `"cpuPercent":12.5`, `"cpuPercent":100.1`, 1),
		"cpu 为负":        strings.Replace(sample(now, ""), `"cpuPercent":12.5`, `"cpuPercent":-0.1`, 1),
		"负载为负":          strings.Replace(sample(now, ""), `"load5":0.3`, `"load5":-1`, 1),
		"超过安全整数":        strings.Replace(sample(now, ""), `"uptimeSecs":3600`, `"uptimeSecs":9007199254740992`, 1),
		"磁盘可用大于总量":      disk("/", "ext4", 1, 2),
		"磁盘超 64 项":      strings.Replace(sample(now, ""), `{"mount":"/","fs":"ext4","totalBytes":1000,"availableBytes":1000}`, disks(65), 1),
		"挂载点超长":         disk(strings.Repeat("a", 513), "ext4", 1, 1),
		"文件系统名超长":       disk("/", strings.Repeat("f", 33), 1, 1),
		"挂载点为空":         disk("", "ext4", 1, 1),
		"挂载点含控制字符":      disk("/data\nfake", "ext4", 1, 1),
		"文件系统名含控制字符":    disk("/", "ext4\x00", 1, 1),
		"采样早于上报超 10 分钟": sample(now-10*60*1000-1, ""),
		"采样晚于上报超 10 分钟": sample(now+10*60*1000+1, ""),
		"未知字段":          sample(now, `,"gpuPercent":1`),
		"类型不符":          strings.Replace(sample(now, ""), `"cpuPercent":12.5`, `"cpuPercent":"12.5"`, 1),
		"多个 JSON 值":     sample(now, "") + " {}",
	} {
		if s, err := Parse(json.RawMessage(bad), now); err == nil || s != nil {
			t.Errorf("%s：应拒绝", name)
		}
	}
}

func TestViewOf(t *testing.T) {
	now := time.Now()
	fresh, _ := Parse(json.RawMessage(sample(now.Add(-4*time.Minute).UnixMilli(), "")), now.UnixMilli())
	raw, _ := json.Marshal(fresh)
	v := ViewOf(raw, now)
	if v == nil || v.Stale {
		t.Fatalf("4 分钟内的样本不应过期: %+v", v)
	}
	out, _ := json.Marshal(v)
	if !strings.Contains(string(out), `"stale":false`) || !strings.Contains(string(out), `"sampledUnixMs":`) || !strings.Contains(string(out), `"disks":[{"mount":"/"`) {
		t.Fatalf("视图应平铺样本字段并带 stale: %s", out)
	}
	if v := ViewOf(raw, now.Add(2*time.Minute)); v == nil || !v.Stale {
		t.Fatal("超过 5 分钟应标过期")
	}
	for _, empty := range []string{"", "null"} {
		if ViewOf(json.RawMessage(empty), now) != nil {
			t.Fatalf("没有样本时应为 nil: %q", empty)
		}
	}
}
