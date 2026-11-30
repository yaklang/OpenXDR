package suppressreview

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// 截断的回复里就算有完整的批准 JSON 也不采用；按暂时不可用处理，草案留待重试，不按拒绝进冷却
func TestJudgeTruncatedReplyIsUnavailable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"{\"approve\":true,\"reason\":\"ok\"} 但是"},"finish_reason":"length"}]}`)
	}))
	defer srv.Close()
	r := New(nil, nil, nil, func() (string, string) { return srv.URL, "" }, func() string { return "m" }, nil)
	if ok, _, err := r.Judge(context.Background(), "m", "材料"); ok || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("截断的批准不应采用：%v %v", ok, err)
	}
}
