package containment

// fixed 测试里给可调参数一个固定值
func fixed[T any](v T) func() T { return func() T { return v } }
