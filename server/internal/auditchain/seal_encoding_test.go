package auditchain

import (
	"testing"
	"time"
)

func TestAuditSealEncoding(t *testing.T) {
	key := []byte("fixture-key")
	base := entry{seq: 1, id: "id", ts: time.Unix(10, 123456000).UTC(), user: "ab", action: "c"}
	for _, tc := range []struct {
		name     string
		change   func(*entry)
		previous string
		same     bool
	}{
		{"timezone_independent", func(e *entry) { e.ts = e.ts.In(time.FixedZone("UTC+8", 8*3600)) }, "previous", true},
		{"timestamp_precision_is_signed", func(e *entry) { e.ts = e.ts.Add(time.Microsecond) }, "previous", false},
		{"adjacent_fields_have_separate_boundaries", func(e *entry) { e.user, e.action = "a", "bc" }, "previous", false},
		{"previous_link_is_signed", func(*entry) {}, "other", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := base
			tc.change(&changed)
			if same := base.seal(key, "previous") == changed.seal(key, tc.previous); same != tc.same {
				t.Fatalf("封印相等 %t，期望 %t", same, tc.same)
			}
		})
	}
}
