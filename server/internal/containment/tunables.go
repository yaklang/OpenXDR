package containment

// get 读运行中可调的参数，控制台改了下一次用到就生效；没配的按零值
func get[T any](f func() T) T {
	var v T
	if f != nil {
		v = f()
	}
	return v
}
