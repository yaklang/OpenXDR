package connector

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

type schemaNode struct {
	Properties map[string]schemaNode `json:"properties"`
	Items      *schemaNode           `json:"items"`
	Examples   []json.RawMessage     `json:"examples"`
}

func TestConnectorSchemas(t *testing.T) {
	for id, name := range map[int]string{2004: "detection-finding", 4001: "network-activity", 4003: "dns-activity"} {
		t.Run(name, func(t *testing.T) {
			b, err := os.ReadFile("../../../documentation/openapi/connector/ocsf-1.10.0-" + name + ".schema.json")
			if err != nil {
				t.Fatal(err)
			}
			var doc schemaNode
			if err := json.Unmarshal(b, &doc); err != nil {
				t.Fatal(err)
			}
			checkFields(t, doc, classes[id], "")
			if len(doc.Examples) != 1 {
				t.Fatal("每类需有一条样例")
			}
			var stamp struct{ Time int64 }
			if err := json.Unmarshal(doc.Examples[0], &stamp); err != nil {
				t.Fatal(err)
			}
			row, err := json.Marshal(doc.Examples[0])
			if err != nil {
				t.Fatal(err)
			}
			events, bad, err := ParseBatch(row, time.UnixMilli(stamp.Time))
			if err != nil || len(bad) > 0 || len(events) != 1 || events[0].ClassUID != id || len(events[0].Unmapped) != 0 {
				t.Fatalf("样例错误 %v %v %v", events, bad, err)
			}
		})
	}
}

func checkFields(t *testing.T, node schemaNode, f fields, path string) {
	t.Helper()
	if len(node.Properties) != len(f) {
		t.Fatalf("%s 字段数不同", path)
	}
	for key, kind := range f {
		child, ok := node.Properties[key]
		if !ok {
			t.Fatalf("缺少 %s%s", path, key)
		}
		switch k := kind.(type) {
		case fields:
			checkFields(t, child, k, path+key+".")
		case array:
			if child.Items == nil {
				t.Fatalf("%s%s 应为数组", path, key)
			}
			checkFields(t, *child.Items, fields(k), path+key+"[].")
		default:
			if kind == "ips" {
				if child.Items == nil || child.Items.Items != nil || child.Items.Properties != nil {
					t.Fatalf("%s%s 应为地址数组", path, key)
				}
				continue
			}
			if child.Items != nil || child.Properties != nil {
				t.Fatalf("%s%s 应为标量", path, key)
			}
		}
	}
}
