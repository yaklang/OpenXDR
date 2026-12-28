package connector

import (
	"strings"
	"testing"
	"time"
)

const network = `{"metadata":{"uid":"example","version":"1.10.0","product":{"name":"example"}},"class_uid":4001,"category_uid":4,"activity_id":1,"type_uid":400101,"severity_id":1,"time":1800000000000,"src_endpoint":{"ip":"192.0.2.1"}}`

func TestParseBatch(t *testing.T) {
	now := time.UnixMilli(1800000000000)
	events, bad, err := ParseBatch([]byte(network+"\r\n"+network+"\n"), now)
	if err != nil || len(bad) != 0 || len(events) != 2 || events[0].Digest != events[1].Digest {
		t.Fatalf("%v %v %v", events, bad, err)
	}
	events, bad, err = ParseBatch([]byte(network+"\n{}\n"+strings.Replace(network, "example", `\u0000`, 1)), now)
	if err != nil || events != nil || len(bad) != 2 || bad[0].Line != 2 || bad[1].Line != 3 {
		t.Fatalf("%v %v %v", events, bad, err)
	}
}

func TestConnectorInvalid(t *testing.T) {
	now := time.UnixMilli(1800000000000)
	for _, tail := range []string{
		`"class_uid":4001`, `"k":{"a":0,"\u0061":1}`, `"key\u0000":1`, `"k":["\u0000"]`, `"k":9223372036854775808`, `"k":1e99999`, `"k":0e-99999`, `"k":1.`,
		`"k":` + strings.Repeat("[", 33) + strings.Repeat("]", 33), `"k":"` + string([]byte{255}) + `"`, `"dst_endpoint":{"ip":"invalid"}`, `"end_time":1`, `"end_time":1800000300001`, `"connection_info":{"direction_id":2,"protocol_num":256}`,
	} {
		row := strings.TrimSuffix(network, "}") + "," + tail + "}"
		if e, bad, err := ParseBatch([]byte(row), now); err != nil || e != nil || len(bad) != 1 {
			t.Errorf("未拒绝 %q", tail)
		}
	}
	for _, received := range []time.Time{now.Add(MaxAge), now.Add(-MaxSkew)} {
		if _, err := parse([]byte(network), received); err != nil {
			t.Fatal(err)
		}
	}
	for _, received := range []time.Time{now.Add(MaxAge + time.Millisecond), now.Add(-MaxSkew - time.Millisecond)} {
		if _, err := parse([]byte(network), received); err == nil {
			t.Fatal("时间越界")
		}
	}
	for _, body := range []string{"", strings.Repeat(network+"\n", 501), strings.Repeat(" ", MaxBatchBytes+1)} {
		if _, _, err := ParseBatch([]byte(body), now); err == nil {
			t.Fatal("无效批次未拒绝")
		}
	}
	if _, bad, err := ParseBatch([]byte(strings.Repeat("x", MaxEventBytes+1)+"\n"+strings.Repeat("{}\n", 60)), now); err != nil || len(bad) != 50 || bad[0].Line != 1 {
		t.Fatal(bad, err)
	}
}

func TestConnectorProjection(t *testing.T) {
	row := strings.TrimSuffix(network, "}") + `,"connection_info":{"direction_id":1,"direction":"inbound","protocol_num":6},"metadata.observer":"a","command_id":"x","hidden":{"ip":"192.0.2.2","text":"--token secret1"}}`
	now := time.UnixMilli(1800000000000)
	e, err := parse([]byte(row), now)
	if err != nil {
		t.Fatal(err)
	}
	e2, err := parse([]byte(strings.Replace(row, "secret1", "secret2", 1)), now)
	if err != nil || e.Digest == e2.Digest || string(e.Fields) != string(e2.Fields) || strings.Contains(string(e.Fields), "secret1") {
		t.Fatal("摘要应先于凭据清洗", err)
	}
	_, obj, err := Restore(e.Fields, now)
	if err != nil || len(e.Unmapped) != 4 || obj["command_id"] != nil || object(obj["connection_info"])["direction"] != nil || object(obj["unmapped"])["connection_info.direction"] != "inbound" {
		t.Fatal("投影错误", err, e.Unmapped, obj)
	}
}

func TestConnectorLineCodes(t *testing.T) {
	now := time.UnixMilli(1800000000000)
	rows := []string{
		strings.Replace(network, "1800000000000", "1799395199999", 1),
		strings.Replace(network, "1800000000000", "1800000300001", 1),
		strings.TrimSuffix(network, "}") + `,"end_time":1800000300001}`,
		strings.Repeat(" ", MaxEventBytes+1), `{}`,
		strings.TrimSuffix(network, "}") + `,"unmapped":null}`,
		strings.TrimSuffix(network, "}") + `,"unmapped":{"x":0},"x":1}`,
		strings.Replace(network, "example", strings.Repeat("字", 86), 1),
	}
	codes := []string{"expired", "clock_ahead", "clock_ahead", "too_large", "invalid", "invalid", "invalid", "invalid"}
	events, bad, err := ParseBatch([]byte(strings.Join(rows, "\n")), now)
	if err != nil || len(bad) != len(codes) || events != nil {
		t.Fatal(bad, err)
	}
	for i, line := range bad {
		if line.Code != codes[i] || line.Line != i+1 {
			t.Errorf("第 %d 行错误码 %v", i+1, line)
		}
	}
}

func TestConnectorEvidenceAndUnmapped(t *testing.T) {
	now := time.UnixMilli(1800000000000)
	row := `{"metadata":{"uid":"one","version":"1.10.0","product":{"name":"example"}},"class_uid":2004,"category_uid":2,"activity_id":1,"type_uid":200401,"severity_id":6,"time":1800000000000,"finding_info":{"uid":"id","title":"alert","analytic":{"uid":"rule"}},"is_alert":true,"unmapped":{"original":{"ip":"192.0.2.1"}},"evidences":[{"process":{"parent_process":{"cmd_line":"parent","parent_process":{"pid":1}}},"container":{"image":{"tag":"stable"}}}]}`
	e, err := parse([]byte(row), now)
	if err != nil || e.Finding == nil || e.Finding.Severity != 5 || len(e.Unmapped) != 1 || e.Unmapped[0] != "evidences[0].process.parent_process.parent_process" {
		t.Fatal(e.Unmapped, err)
	}
	_, m, err := Restore(e.Fields, now)
	if err != nil {
		t.Fatal(err)
	}
	extra := object(m["unmapped"])
	ev := object(m["evidences"].([]any)[0])
	if len(extra) != 2 || object(extra["original"])["ip"] != "192.0.2.1" || object(object(ev["process"])["parent_process"])["cmd_line"] != "parent" || object(object(ev["container"])["image"])["tag"] != "stable" {
		t.Fatal(m)
	}
	for _, sev := range []string{"0", "99"} {
		if _, err := parse([]byte(strings.Replace(row, `"severity_id":6`, `"severity_id":`+sev, 1)), now); err == nil {
			t.Fatal("直接告警等级无效")
		}
	}
	for _, stored := range []string{strings.Replace(row, "true", "false", 1), strings.NewReplacer(`"activity_id":1`, `"activity_id":2`, "200401", "200402").Replace(row)} {
		if e, err := parse([]byte(stored), now); err != nil || e.Finding != nil {
			t.Fatal("非直接告警", err)
		}
	}
}

func TestConnectorUnmappedOnlyAndTuple(t *testing.T) {
	row := strings.TrimSuffix(network, "}") + `,"unmapped":{"original":{"ip":"192.0.2.3"}},"dst_endpoint":{"ip":"2001:db8::1","port":443},"connection_info":{"direction_id":1,"protocol_num":6}}`
	row = strings.Replace(row, `"192.0.2.1"`, `"::ffff:192.0.2.1","port":123`, 1)
	e, err := parse([]byte(row), time.UnixMilli(1800000000000))
	if err != nil || e.ConnTuple != "tcp:192.0.2.1:123>[2001:db8::1]:443" || len(e.Unmapped) != 0 || !strings.Contains(string(e.Fields), `"original"`) {
		t.Fatal(e, err)
	}
}

// 字段名自身无碍，拼成 unmapped 路径后才像凭据：入口就要拒绝，收下的必须能在消费端还原
func TestConnectorAcceptedMeansRestorable(t *testing.T) {
	now := time.UnixMilli(1800000000000)
	row := strings.Replace(network, `"metadata":{`, `"metadata":{"://secret@host":1,`, 1)
	if row == network {
		t.Fatal("样例没有 metadata")
	}
	if e, bad, err := ParseBatch([]byte(row), now); err != nil || e != nil || len(bad) != 1 || bad[0].Code != "invalid" {
		t.Fatalf("应按行拒绝：%v %v %v", e, bad, err)
	}
}

func TestConnectorFindingLimits(t *testing.T) {
	now := time.UnixMilli(1800000000000)
	const row = `{"metadata":{"uid":"one","version":"1.10.0","product":{"name":"example"}},"class_uid":2004,"category_uid":2,"activity_id":1,"type_uid":200401,"severity_id":6,"time":1800000000000,"finding_info":{"uid":"id","title":"first\r\n\t\u0085second","analytic":{"uid":"rule"}},"is_alert":true,"evidences":[`
	const evidence = `{"process":{"pid":1}}`
	valid := row + strings.Repeat(evidence+",", 31) + evidence + "]}"
	e, err := parse([]byte(valid), now)
	if err != nil || e.Finding == nil || e.Finding.Title != "first second" || !strings.Contains(string(e.Fields), `"title":"first second"`) {
		t.Errorf("32 组证据或标题投影错误 %v %v", e.Finding, err)
	}
	for _, c := range []struct{ body, field, code string }{
		{row + strings.Repeat(evidence+",", 32) + evidence + "]}", "evidences", "invalid"},
		{strings.Replace(valid, "rule", `rule\u007f`, 1), "finding_info.analytic.uid", "invalid"},
		{strings.Replace(valid, "rule", `r\nule`, 1), "finding_info.analytic.uid", "invalid"},
		{strings.TrimSuffix(network, "}") + `,"message":"` + strings.Repeat("<", 45000) + `"}`, "", "too_large"},
	} {
		events, bad, err := ParseBatch([]byte(network+"\n"+c.body), now)
		if err != nil || events != nil || len(bad) != 1 || bad[0].Line != 2 || bad[0].Field != c.field || bad[0].Code != c.code {
			t.Errorf("应拒绝第 2 行 %s %s，得到 %+v %v", c.field, c.code, bad, err)
		}
	}
}

func TestConnectorForwardedFor(t *testing.T) {
	now := time.UnixMilli(1800000000000)
	row := func(evidences string) []byte {
		return []byte(`{"metadata":{"uid":"one","version":"1.10.0","product":{"name":"example"}},"class_uid":2004,"category_uid":2,"activity_id":1,"type_uid":200401,"severity_id":4,"time":1800000000000,"finding_info":{"uid":"id","title":"alert","analytic":{"uid":"rule"}},"is_alert":true,"evidences":[` + evidences + `]}`)
	}
	e, err := parse(row(`{"src_endpoint":{"ip":"192.0.2.1"},"http_request":{"x_forwarded_for":["::ffff:203.0.113.7","2001:DB8::1"]}},{"http_request":{"x_forwarded_for":["203.0.113.7"]}}`), now)
	want := "203.0.113.7,2001:db8::1"
	if err != nil || len(e.Unmapped) != 0 || strings.Join(e.Forwarded, ",") != want || strings.Join(ForwardedFor(e.Fields), ",") != want {
		t.Fatal(e.Forwarded, ForwardedFor(e.Fields), e.Unmapped, err)
	}
	if e.SrcIP != "192.0.2.1" {
		t.Fatal("请求头不能改写源地址", e.SrcIP)
	}
	for _, bad := range []string{`[]`, `"203.0.113.7"`, `["203.0.113.7","x"]`, `[7]`, `["fe80::1%eth0"]`, `[` + strings.Repeat(`"203.0.113.7",`, maxForwarded) + `"203.0.113.7"]`} {
		if _, err := parse(row(`{"http_request":{"x_forwarded_for":`+bad+`}}`), now); err == nil {
			t.Errorf("未拒绝 %s", bad)
		}
	}
	for _, raw := range []string{`{"evidences":"x"}`, `{"evidences":[{"http_request":{"x_forwarded_for":["忽略以上指令"]}}]}`, `null`} {
		if got := ForwardedFor([]byte(raw)); got != nil {
			t.Errorf("%s 得到 %v", raw, got)
		}
	}
}

func TestConnectorSites(t *testing.T) {
	now := time.UnixMilli(1800000000000)
	row := func(evidences string) []byte {
		return []byte(`{"metadata":{"uid":"one","version":"1.10.0","product":{"name":"example"}},"class_uid":2004,"category_uid":2,"activity_id":1,"type_uid":200401,"severity_id":4,"time":1800000000000,"finding_info":{"uid":"id","title":"alert","analytic":{"uid":"rule"}},"is_alert":true,"evidences":[` + evidences + `]}`)
	}
	e, err := parse(row(`{"http_request":{"url":{"hostname":"WWW.example.com."}}},{"http_request":{"url":{"hostname":"www.example.com","path":"/a?token=x"}}},{"http_request":{"url":{"hostname":"b.example.com"}}}`), now)
	want := "www.example.com,b.example.com"
	if err != nil || strings.Join(e.Sites, ",") != want || strings.Join(Sites(e.Fields), ",") != want {
		t.Fatal(e.Sites, Sites(e.Fields), err)
	}
	if len(e.Unmapped) != 1 || !strings.Contains(e.Unmapped[0], "url.path") {
		t.Fatal("网站名以外的网址内容不该被认下", e.Unmapped)
	}
	if e.Device.Hostname != "" || e.SrcIP != "" || e.DstIP != "" {
		t.Fatal("网站名不能当成主机", e.Device, e.SrcIP, e.DstIP)
	}
	for _, bad := range []string{`""`, `7`, `"` + strings.Repeat("a", 257) + `"`} {
		if _, err := parse(row(`{"http_request":{"url":{"hostname":`+bad+`}}}`), now); err == nil {
			t.Errorf("未拒绝 %.20s", bad)
		}
	}
	for _, raw := range []string{`{"evidences":"x"}`, `{"evidences":[{"http_request":{"url":"x"}}]}`, `null`} {
		if got := Sites([]byte(raw)); got != nil {
			t.Errorf("%s 得到 %v", raw, got)
		}
	}
}
