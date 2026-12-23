package ingest

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/internal/connector"
	"openxdr/server/internal/sigma"
)

func TestConnectorEnvelopeCompatibility(t *testing.T) {
	legacy := []byte(`{"version":1,"id":"11111111-1111-4111-8111-111111111111","partition_key":"host","timestamp":"2026-12-20T00:00:00Z","class_uid":4001,"source":"sensor","raw":{}}`)
	old, err := Unmarshal(legacy)
	if err != nil || old.Connector != nil {
		t.Fatal("旧信封不能依赖连接器字段", err)
	}
	o := connector.Origin{IntegrationID: uuid.New(), GroupID: uuid.New(), Received: time.Now()}
	old.Connector = &o
	if old.Validate() == nil {
		t.Fatal("其他来源不能带连接器凭据")
	}
	old.Connector = nil
	old.Source = connector.Source
	if old.Validate() == nil {
		t.Fatal("连接器缺失来源")
	}
	event := connector.Event{UID: "example", ClassUID: 4001, Time: o.Received, SrcIP: "192.0.2.1"}
	a := ConnectorEnvelope(o, event)
	o.GroupID = uuid.New()
	o.Received = o.Received.Add(time.Minute)
	if a.ID != ConnectorEnvelope(o, event).ID {
		t.Fatal("重投改变了事件标识")
	}
	event.Digest[0]++
	if a.ID == ConnectorEnvelope(o, event).ID {
		t.Fatal("不同内容不能共用标识")
	}
}

func TestConnectorSigmaSignalsAndBacktest(t *testing.T) {
	dir := t.TempDir()
	rule := `title: 信号
id: signal
openxdr_signal: true
level: informational
logsource: {category: network_connection, product: linux}
detection:
  selection: [exampleword]
  condition: selection
`
	if err := os.WriteFile(filepath.Join(dir, "signal.yml"), []byte(rule), 0600); err != nil {
		t.Fatal(err)
	}
	engine := sigma.LoadDir(dir)
	raw := map[string]any{"metadata": map[string]any{"correlation_scope": "example"}, "unmapped": map[string]any{"text": "exampleword"}}
	if len(engine.Rules()) != 1 {
		t.Fatal("信号规则加载失败")
	}
	check := func(os string, want bool) {
		t.Helper()
		hits := engine.EvaluateSignals(4001, os, raw)
		if (len(hits) == 1) != want || engine.Rules()[0].Matches(4001, os, raw) != want {
			t.Fatalf("系统 %q 信号与回测预期 %v，实际 %v", os, want, hits)
		}
	}
	check("linux", false)
	raw["message"] = "exampleword"
	check("", false)
	check("linux", true)
	check("windows", false)
	delete(raw, "metadata")
	check("", true)
	if raw["unmapped"] == nil {
		t.Fatal("回测不能改原始证据")
	}
}
