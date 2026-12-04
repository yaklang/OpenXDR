//go:build integration

package eventsearch

import (
	"encoding/json"
	"testing"
	"time"

	"openxdr/server/ent/event"
	"openxdr/server/internal/testdb"
)

func TestStructuredFieldParity(t *testing.T) {
	ctx, db := testdb.New(t)
	for _, tc := range []struct {
		name   string
		raw    string
		fields Fields
		want   bool
	}{
		{"empty_string_present", `{"file":{"path":""}}`, Fields{"filePath": ""}, true},
		{"missing_leaf", `{"file":{"name":"notes"}}`, Fields{"filePath": ""}, false},
		{"explicit_null", `{"file":{"path":null}}`, Fields{"filePath": ""}, false},
		{"scalar_parent", `{"process":"worker"}`, Fields{"processName": "worker"}, false},
		{"escaped_command_line", `{"process":{"cmd_line":"echo \"主机\"\n"}}`, Fields{"commandLine": "echo \"主机\"\n"}, true},
		{"literal_wildcards", `{"file":{"path":"hosts.json"}}`, Fields{"filePath": "%.json"}, false},
		{"case_sensitive_name", `{"process":{"name":"Worker"}}`, Fields{"processName": "worker"}, false},
		{"decimal_port_text", `{"dst_endpoint":{"port":80}}`, Fields{"dstPort": "080"}, false},
		{"criteria_keep_endpoint_direction", `{"src_endpoint":{"ip":"192.0.2.1","port":80},"dst_endpoint":{"port":443}}`, Fields{"srcIp": "192.0.2.1", "dstPort": "80"}, false},
		{"unknown_field_in_conjunction", `{"process":{"name":"worker","owner":"ops"}}`, Fields{"processName": "worker", "owner": "ops"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := json.RawMessage(tc.raw)
			row := db.Event.Create().SetTs(time.Now()).SetClassUID(4001).SetSource("sensor").SetRaw(raw).SaveX(ctx)
			hot := db.Event.Query().Where(event.IDEQ(row.ID), tc.fields.Predicate()).ExistX(ctx)
			cold := tc.fields.Match(raw)
			if hot != tc.want || cold != tc.want {
				t.Fatalf("热表匹配 %t，归档匹配 %t，期望 %t", hot, cold, tc.want)
			}
		})
	}
}
