//go:build integration

package auth_test

import (
	"net/http"
	"strings"
	"testing"
)

// 覆盖长度已知、分块传输、尾随空白和多 JSON 输入，拒绝后不得创建会话。
func TestLoginRequestBodyLimit(t *testing.T) {
	ctx, db, ts := setup(t)
	valid := `{"username":"viewer","password":"password1"}`
	for _, tc := range []struct {
		name    string
		body    string
		chunked bool
		want    int
	}{
		{"正常凭据", valid, false, http.StatusOK},
		{"恰好四千零九十六字节", valid + strings.Repeat(" ", 4096-len(valid)), false, http.StatusOK},
		{"已知长度超过上限", valid + strings.Repeat(" ", 4097-len(valid)), false, http.StatusRequestEntityTooLarge},
		{"分块超过上限", valid + strings.Repeat(" ", 4097-len(valid)), true, http.StatusRequestEntityTooLarge},
		{"分块超大字段", `{"username":"viewer","password":"` + strings.Repeat("x", 8192) + `"}`, true, http.StatusRequestEntityTooLarge},
		{"尾随第二个JSON", valid + `{}`, false, http.StatusBadRequest},
		{"坏JSON", `{"username":`, false, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := db.Session.Query().CountX(ctx)
			req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/login", strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			if tc.chunked {
				req.ContentLength = -1
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Fatalf("预期 %d，实际 %d", tc.want, resp.StatusCode)
			}
			if tc.want != http.StatusOK {
				if len(resp.Cookies()) != 0 || db.Session.Query().CountX(ctx) != before {
					t.Fatal("拒绝的请求不应签发 cookie 或创建会话")
				}
			} else if len(resp.Cookies()) == 0 || db.Session.Query().CountX(ctx) != before+1 {
				t.Fatal("合法登录应签发会话")
			}
		})
	}
}
