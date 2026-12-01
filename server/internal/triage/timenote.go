package triage

import (
	"fmt"
	"time"
)

// DisplayLocation 写给人看的时间所用的时区，由 main 按 DISPLAY_TZ 设置。
// 证据与工具结果一律是 UTC，不交代的话模型会把 02:09Z 原样写成「02:09」，读者按本地时间理解就差了时差
var DisplayLocation = time.UTC

// TimeNote 系统提示里的时间口径说明
func TimeNote() string {
	return fmt.Sprintf("\n时间口径：工具结果、证据与数据里的时间都是 UTC（带 Z 或 +00:00）。回复、报告、待办等写给人看的时间一律换算成 %s（UTC%s）并注明，引用原始时间戳时保留原样。",
		DisplayLocation, time.Now().In(DisplayLocation).Format("-07:00"))
}
