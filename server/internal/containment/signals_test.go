package containment

import "testing"

// has 情报命中的哈希必须同时对上文件的哈希与路径，父进程或关联文件碰上的不算
func TestFileInfoHas(t *testing.T) {
	const hash = "ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12"
	f := fileInfo{Path: "/tmp/x", SHA256: hash}
	if !f.has(hash) {
		t.Fatal("同一文件的 SHA-256 应命中")
	}
	if (fileInfo{SHA256: hash}).has(hash) {
		t.Fatal("无路径无法隔离，不应命中")
	}
	if f.has("") {
		t.Fatal("空哈希不应命中")
	}
	if f.has("deadbeef") {
		t.Fatal("不匹配的哈希不应命中")
	}
}
