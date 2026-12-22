package airuntime

import "testing"

func TestAvailability(t *testing.T) {
	var seen []Outage
	var affected ModelScope
	r := &Runtime{catalog: Catalog{failoverModels: []string{"a", "b"}, piFailoverModels: []string{"b"}}, opts: Options{OnAvailability: func(scope ModelScope, reason Outage) { affected = scope; seen = append(seen, reason) }}}
	for _, tt := range []struct {
		status int
		code   string
		want   Outage
	}{
		{401, "", InvalidKey}, {403, "", InvalidKey}, {402, "", QuotaExhausted}, {429, "insufficient_quota", QuotaExhausted}, {400, "insufficient_balance_error", QuotaExhausted}, {429, "", 0}, {500, "", 0}, {0, "", 0},
	} {
		seen = nil
		failure := ClassifyTurnFailure("timeout", map[string]any{"status": tt.status, "upstream": map[string]any{"type": tt.code, "message": "PRIVATE"}})
		attempts := ModelFailures{"a": failure}
		if r.Exhausted(false, attempts) != 0 || len(seen) != 0 {
			t.Fatal("尚有备用")
		}
		attempts["b"] = failure
		if got := r.Exhausted(false, attempts); got != tt.want || (got == 0) != (len(seen) == 0) {
			t.Fatalf("%+v got %v seen %v", tt, got, seen)
		}
	}
	r.ModelSucceeded("unknown")
	if len(seen) != 0 {
		t.Fatal("非候选不能恢复")
	}
	r.ModelSucceeded("b")
	if len(seen) != 1 || seen[0] != 0 || affected != PlatformModels|AssistantModels {
		t.Fatal(seen, affected)
	}
}
