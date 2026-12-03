package auth

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type countedLoginBody struct {
	io.Reader
	read int
}

func (b *countedLoginBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	b.read += n
	return n, err
}

// 未声明长度的请求也必须在读取上限处停止，且不能进入数据库认证。
func TestLoginRequestBodyReadBound(t *testing.T) {
	body := &countedLoginBody{Reader: strings.NewReader(`{"password":"` + strings.Repeat("x", 1<<20))}
	req := httptest.NewRequest(http.MethodPost, "/api/login", body)
	req.ContentLength = -1
	w := httptest.NewRecorder()
	login(nil, w, req)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("超大请求应返回 413，实际 %d", w.Code)
	}
	if body.read > 4097 {
		t.Fatalf("读取了 %d 字节，应最多读取上限加一个探测字节", body.read)
	}
}
