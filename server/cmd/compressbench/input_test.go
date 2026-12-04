package main

import (
	"slices"
	"strings"
	"testing"
)

func TestBenchmarkInputRejectsIncompleteFiles(t *testing.T) {
	const flow = `{"connection_info":{"protocol_num":6},"src_endpoint":{"ip":"192.0.2.3"}}`
	for _, tc := range []struct{ name, source, data, reason string }{
		{"采集端空文件", "agent", "", "没有事件"}, {"探针空文件", "sensor", "", "没有事件"},
		{"中间空行", "agent", "{}\n \t\n{}", "第 2 行是空行"},
		{"采集端数组", "agent", "{}\n[]", "第 2 行: 不是 JSON 对象"},
		{"采集端空值", "agent", "null", "第 1 行: 不是 JSON 对象"},
		{"采集端字段类型错误", "agent", "{}\n" + `{"ts_unix_ns":"bad"}`, "第 2 行: 解析事件字段"},
		{"探针格式截断", "sensor", flow + "\n{", "第 2 行: 不是 JSON 对象"},
		{"探针空值", "sensor", "null", "第 1 行: 不是 JSON 对象"},
		{"探针字段类型错误", "sensor", `{"duration_ms":"bad"}`, "第 1 行: 解析事件字段"},
		{"无协议", "sensor", flow + "\n{}", "第 2 行: 缺少 connection_info.protocol_num"},
		{"负持续时间", "sensor", `{"duration_ms":-1,"connection_info":{"protocol_num":6}}`, "第 1 行: duration_ms 不能为负数"},
		{"缺少会话标识", "sensor", `{"connection_info":{"protocol_num":6},"query":{},"tls":{},"http_request":{}}`, "第 1 行: 没有 src/dst/query/tls/http"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := benchInput(t, tc.data)
			var err error
			if tc.source == "agent" {
				rows, e := loadAgentInput(path)
				err = e
				if rows != nil {
					t.Fatal("失败时返回了部分事件")
				}
			} else {
				rows, e := loadSensorInput(path)
				err = e
				if rows != nil {
					t.Fatal("失败时返回了部分会话")
				}
			}
			if err == nil || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("诊断 %v", err)
			}
		})
	}
}

func TestAgentEnvelopePrecedence(t *testing.T) {
	for _, tc := range []struct{ name, line, proc, parent, user, tuple string }{
		{"保留显式信封", `{"process_guid":"a","parent_process_guid":"b","username":"account","conn_tuple":"stored","process":{"uid":"c","parent_process":{"uid":"d"}},"user":{"name":"other"}}`, "a", "b", "account", "stored"},
		{"从事件体补信封", `{"process":{"uid":"c","parent_process":{"uid":"d"}},"user":{"name":"other"}}`, "c", "d", "other", ""},
		{"缺失目标地址", `{"src_endpoint":{"ip":"192.0.2.5"},"dst_endpoint":{"port":99}}`, "", "", "", ""},
		{"默认连接协议", `{"src_endpoint":{"ip":"192.0.2.5","port":12},"dst_endpoint":{"ip":"192.0.2.6","port":34}}`, "", "", "", "tcp:192.0.2.5:12>192.0.2.6:34"},
		{"DNS 查询元组", `{"query":{"hostname":"example.test"},"src_endpoint":{"ip":"192.0.2.5","port":12},"dst_endpoint":{"ip":"192.0.2.6","port":53}}`, "", "", "", "udp:192.0.2.5:12>192.0.2.6:53"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows, err := loadAgentInput(benchInput(t, tc.line))
			if err != nil || len(rows) != 1 {
				t.Fatalf("事件 %v：%v", rows, err)
			}
			ev := rows[0]
			if ev.RawJson != tc.line || ev.ProcessGuid != tc.proc || ev.ParentProcessGuid != tc.parent || ev.Username != tc.user || ev.ConnTuple != tc.tuple {
				t.Fatalf("信封字段错误：%+v", ev)
			}
		})
	}
}

func TestSensorInputPreservesProtocolMetadata(t *testing.T) {
	const dns = `{"connection_info":{"protocol_num":17},"query":{"hostname":"dns.test","rcode_id":3},"answers":[{"ip":"192.0.2.1"},{},{"ip":"2001:db8::1"}]}`
	const cert = `{"connection_info":{"protocol_num":6},"tls":{"sni":"tls.test","cert":{"subject":"subject","issuer":"issuer","self_signed":true,"not_before":12,"not_after":34}}}`
	rows, err := loadSensorInput(benchInput(t, dns+"\n"+cert))
	if err != nil || len(rows) != 2 {
		t.Fatalf("会话 %v：%v", rows, err)
	}
	if f := rows[0]; f.DnsQuery != "dns.test" || f.DnsRcode != 3 || !slices.Equal(f.DnsAnswers, []string{"192.0.2.1", "2001:db8::1"}) {
		t.Fatalf("DNS 元数据 %+v", f)
	}
	if f := rows[1]; f.TlsCertSubject != "subject" || f.TlsCertIssuer != "issuer" || !f.TlsCertSelfSigned || f.TlsCertNotBefore != 12 || f.TlsCertNotAfter != 34 {
		t.Fatalf("证书元数据 %+v", f)
	}
}
