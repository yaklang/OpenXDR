package triage

import "time"

// 测试里给可调参数一个固定值
func yes() bool { return true }

func every(d time.Duration) func() time.Duration { return func() time.Duration { return d } }
