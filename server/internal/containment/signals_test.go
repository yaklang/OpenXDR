package containment

import "testing"

const (
	fuzzyIOC  = "85612457711447441447344c33ccdc7fdfdcc73011110011107051034404110dcccdc0"
	fuzzyNear = "4a611257712447441447384c33ccdc7fdfdcc73011110011107051034414110dcccdc0"
	fuzzyFar  = "64e0000cb033cc08c000003000abc0c832333c0cc23083330c000cff80000c2030000c"
)

func TestFileInfoHasFuzzy(t *testing.T) {
	f := fileInfo{Path: "/tmp/x", TLSH: fuzzyNear}
	if !f.hasFuzzy(fuzzyIOC, 30) {
		t.Fatal("相似 TLSH 应命中")
	}
	if f.hasFuzzy(fuzzyIOC, 10) {
		t.Fatal("超过阈值不应命中")
	}
	if f.hasFuzzy(fuzzyFar, 30) {
		t.Fatal("不相似不应命中")
	}
	if (fileInfo{Path: "/tmp/x"}).hasFuzzy(fuzzyIOC, 30) {
		t.Fatal("事件无 TLSH 不应命中")
	}
	if (fileInfo{TLSH: fuzzyNear}).hasFuzzy(fuzzyIOC, 30) {
		t.Fatal("无路径无法隔离，不应命中")
	}
	if f.hasFuzzy("bad", 30) {
		t.Fatal("非法 IOC TLSH 不应命中")
	}
}
