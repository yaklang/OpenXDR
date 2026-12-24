package triage

import (
	"strings"
	"testing"
	"time"

	"openxdr/server/internal/facts"
)

func TestTimeNoteNamesDisplayZone(t *testing.T) {
	prev := DisplayLocation
	prevFacts := facts.DisplayLocation
	t.Cleanup(func() {
		DisplayLocation = prev
		facts.DisplayLocation = prevFacts
	})
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	SetDisplayLocation(loc)
	if facts.DisplayLocation != loc {
		t.Fatal("SetDisplayLocation 应同步更新 facts.DisplayLocation")
	}
	note := TimeNote()
	if !strings.Contains(note, "UTC") || !strings.Contains(note, "Asia/Shanghai（UTC+08:00）") {
		t.Fatalf("时间口径说明没写明换算时区：%s", note)
	}
	if !strings.Contains(investigationPrompt(), note) {
		t.Fatal("研判系统提示没带时间口径")
	}
}
