package main

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"openxdr/server/internal/suricata"
)

type importTransport func(*http.Request) (*http.Response, error)

func (f importTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestImportConfiguration(t *testing.T) {
	token := strings.Repeat("t", 32)
	for _, tc := range []struct{ name, endpoint, token string }{
		{"rejects_url_userinfo", "https://operator@collector.example.test/events", token},
		{"rejects_query_in_endpoint", "https://collector.example.test/events?batch=1", token},
		{"rejects_short_bearer_token", "https://collector.example.test/events", token[:31]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: importTransport(func(*http.Request) (*http.Response, error) {
				t.Fatal("配置校验失败仍发出请求")
				return nil, nil
			})}
			count, skipped, err := run(t.Context(), strings.NewReader(testAlert), client, tc.endpoint, tc.token)
			if err == nil || count != 0 || len(skipped) > 0 {
				t.Fatalf("无效配置的导入结果 %d %v %v", count, skipped, err)
			}
		})
	}
}

func TestImportStream(t *testing.T) {
	const endpoint = "https://collector.example.test/events"
	token := strings.Repeat("t", 32)
	accepted := func(t *testing.T, process func(*http.Request)) *http.Client {
		t.Helper()
		return &http.Client{Transport: importTransport(func(r *http.Request) (*http.Response, error) {
			process(r)
			return &http.Response{StatusCode: http.StatusAccepted, Body: http.NoBody}, nil
		})}
	}
	t.Run("preserves_flow_id_and_unknown_metadata", func(t *testing.T) {
		const evidence = `"flow_id":18446744073709551615,"vendor":{"label":"一"}`
		input := strings.Replace(testAlert, `"flow_id":42`, evidence, 1)
		client := accepted(t, func(r *http.Request) {
			body, err := io.ReadAll(r.Body)
			if err != nil || !bytes.Contains(body, []byte(`"flow_id":18446744073709551615`)) || !bytes.Contains(body, []byte(`"vendor":{"label":"一"}`)) {
				t.Fatalf("投递原文丢失证据: %s %v", body, err)
			}
		})
		count, _, err := run(t.Context(), strings.NewReader(input), client, endpoint, token)
		if count != 1 || err != nil {
			t.Fatal(count, err)
		}
	})
	t.Run("max_size_line_with_newline", func(t *testing.T) {
		input := testAlert + strings.Repeat(" ", suricata.MaxEventBytes-len(testAlert)) + "\n"
		count, skipped, err := run(t.Context(), strings.NewReader(input), accepted(t, func(*http.Request) {}), endpoint, token)
		if count != 1 || len(skipped) != 0 || err != nil {
			t.Fatal(count, skipped, err)
		}
	})
	t.Run("tracks_physical_lines_across_blank_and_non_alert", func(t *testing.T) {
		input := "\r\n" + testAlert + "\r\n" + `{"event_type":"dns"}` + "\r\n" + `{"untyped":true}` + "\r\n" + testAlert
		count, skipped, err := run(t.Context(), strings.NewReader(input), accepted(t, func(*http.Request) {}), endpoint, token)
		if count != 2 || !slices.Equal(skipped, []int{4}) || err != nil {
			t.Fatal(count, skipped, err)
		}
	})
	t.Run("read_error_keeps_confirmed_count", func(t *testing.T) {
		input := io.MultiReader(strings.NewReader(testAlert+"\n"), iotest.ErrReader(errors.New("读取中断")))
		count, skipped, err := run(t.Context(), input, accepted(t, func(*http.Request) {}), endpoint, token)
		if count != 1 || len(skipped) != 0 || err == nil {
			t.Fatal(count, skipped, err)
		}
	})
	for _, tc := range []struct {
		name       string
		status     int
		networkErr error
	}{
		{"unacknowledged_http_200_stops_stream", http.StatusOK, nil},
		{"rate_limit_stops_stream", http.StatusTooManyRequests, nil},
		{"uncertain_delivery_stops_stream", 0, io.ErrUnexpectedEOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			client := &http.Client{Transport: importTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if calls == 1 {
					return &http.Response{StatusCode: http.StatusAccepted, Body: http.NoBody}, nil
				}
				if tc.networkErr != nil {
					return nil, tc.networkErr
				}
				return &http.Response{StatusCode: tc.status, Body: http.NoBody}, nil
			})}
			input := "bad\n" + strings.Repeat(testAlert+"\n", 3)
			count, skipped, err := run(t.Context(), strings.NewReader(input), client, endpoint, token)
			if count != 1 || !slices.Equal(skipped, []int{1}) || calls != 2 || err == nil || !strings.Contains(err.Error(), "第 3 行") {
				t.Fatal(count, skipped, calls, err)
			}
		})
	}
}
