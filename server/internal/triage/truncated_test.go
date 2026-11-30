package triage

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestTruncated(t *testing.T) {
	for reason, want := range map[string]bool{"length": true, "stop": false, "tool_calls": false, "": false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprintf(w, `{"choices":[{"message":{"content":"{}"},"finish_reason":%q}]}`, reason)
		}))
		msg, err := NewLLM(srv.URL, "m", "", time.Second).Chat(context.Background(), nil, nil)
		srv.Close()
		if err != nil || (msg.Truncated() != nil) != want {
			t.Errorf("finish_reason=%q：截断=%v，调用错误=%v", reason, msg.Truncated(), err)
		}
	}
}
