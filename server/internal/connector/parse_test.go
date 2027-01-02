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
		t.Fatal("带参数的路径不该被认下，应按未映射保留", e.Unmapped)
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

func TestConnectorHTTPRequestAndCount(t *testing.T) {
	now := time.UnixMilli(1800000000000)
	row := func(extra string) []byte {
		return []byte(`{"metadata":{"uid":"one","version":"1.10.0","product":{"name":"example"}},"class_uid":2004,"category_uid":2,"activity_id":1,"type_uid":200401,"severity_id":4,"time":1800000000000,"finding_info":{"uid":"id","title":"alert","analytic":{"uid":"ban:other","name":"敏感信息探测"}},"is_alert":true` + extra + `}`)
	}
	e, err := parse(row(`,"count":18,"evidences":[{"src_endpoint":{"ip":"198.51.100.7"},"http_request":{"http_method":"get","url":{"hostname":"shop.example.com","path":"/.env"}}},{"http_request":{"http_method":"GET","url":{"path":"/.env"}}},{"http_request":{"http_method":"POST","url":{"path":"/wp-login.php"}}},{"http_request":{"http_method":"HEAD"}}]`), now)
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Unmapped) != 0 {
		t.Fatalf("应全部在白名单内：%v", e.Unmapped)
	}
	if HitCount(e.Fields) != 18 || AnalyticName(e.Fields) != "敏感信息探测" {
		t.Fatalf("count=%d name=%q", HitCount(e.Fields), AnalyticName(e.Fields))
	}
	reqs := HTTPRequests(e.Fields)
	if len(reqs) != 2 || reqs[0] != "GET /.env" || reqs[1] != "POST /wp-login.php" {
		t.Fatalf("HTTPRequests 不对：%+v", reqs)
	}
	// 新增的辅助字段不合格时不能 400 拒收整条告警，而是移入 unmapped 忽略
	for _, tc := range []struct{ extra, unmapped string }{
		{`,"count":0`, "count"},
		{`,"count":-1`, "count"},
		{`,"count":"5"`, "count"},
		{`,"evidences":[{"http_request":{"http_method":"GET / HTTP/1.1"}}]`, "evidences[0].http_request.http_method"},
		{`,"evidences":[{"http_request":{"http_method":"1GET"}}]`, "evidences[0].http_request.http_method"},
		{`,"evidences":[{"http_request":{"http_method":"` + strings.Repeat("A", 17) + `"}}]`, "evidences[0].http_request.http_method"},
		{`,"evidences":[{"http_request":{"url":{"path":"/.env?token=secret"}}}]`, "evidences[0].http_request.url.path"},
		{`,"evidences":[{"http_request":{"url":{"path":"/.env#frag"}}}]`, "evidences[0].http_request.url.path"},
		{`,"evidences":[{"http_request":{"url":{"path":"http://example.com/.env"}}}]`, "evidences[0].http_request.url.path"},
		{`,"evidences":[{"http_request":{"url":{"path":"/a b"}}}]`, "evidences[0].http_request.url.path"},
		{`,"evidences":[{"http_request":{"url":{"path":"/` + strings.Repeat("a", 512) + `"}}}]`, "evidences[0].http_request.url.path"},
	} {
		got, err := parse(row(tc.extra), now)
		if err != nil {
			t.Errorf("不合格辅助字段不应拒收告警 %s: %v", tc.extra, err)
			continue
		}
		if len(got.Unmapped) != 1 || got.Unmapped[0] != tc.unmapped {
			t.Errorf("应将 %s 移入 unmapped，得到 %v", tc.unmapped, got.Unmapped)
		}
		if HitCount(got.Fields) != 0 || len(HTTPRequests(got.Fields)) != 0 {
			t.Errorf("不合格值不应进入提取结果：count=%d reqs=%v", HitCount(got.Fields), HTTPRequests(got.Fields))
		}
		// 带 ?/# 的坏路径落入 unmapped 前必须裁掉参数和片段
		if strings.Contains(string(got.Fields), "token=secret") || strings.Contains(string(got.Fields), "#frag") {
			t.Errorf("坏路径的参数或片段泄露进了投影：%s", got.Fields)
		}
	}
	// 读脏数据时忽略非法值
	for _, raw := range []string{
		`null`,
		`{"count":-5,"finding_info":{"analytic":{"name":"  "}},"evidences":[{"http_request":{"http_method":"BAD METHOD","url":{"path":"/.env?token=1"}}}]}`,
	} {
		if HitCount([]byte(raw)) != 0 || AnalyticName([]byte(raw)) != "" || len(HTTPRequests([]byte(raw))) != 0 {
			t.Errorf("脏数据应返回空：%s", raw)
		}
	}
}

func TestConnectorHTTPPathRedaction(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	cases := []struct{ in, want string }{
		// 必须保留的攻击特征、UUID、纯数字与普通路径
		{"/.env", "GET /.env"},
		{"/.git/config", "GET /.git/config"},
		{"/wp-login.php", "GET /wp-login.php"},
		{"/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "GET /vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"},
		{"/actuator/gateway/routes", "GET /actuator/gateway/routes"},
		{"/cgi-bin/luci/;stok=/locale", "GET /cgi-bin/luci/locale"},
		{"/orders/550e8400-e29b-41d4-a716-446655440000/1234567890", "GET /orders/550e8400-e29b-41d4-a716-446655440000/1234567890"},
		{"/share/550e8400-e29b-41d4-a716-446655440000/987654321", "GET /share/***/987654321"},
		{"/reset-password/complete", "GET /reset-password/complete"},
		{"/api/check-health-status-endpoint", "GET /api/check-health-status-endpoint"},
		{"/..;/manager/html", "GET /..;/manager/html"},
		{"/.git/", "GET /.git/"},
		{"/backup-2024.database.sql", "GET /backup-2024.database.sql"},
		{"/token/wp-login.php", "GET /token/wp-login.php"},
		// 必须脱敏的矩阵参数、JWT、长随机串、敏感前缀后续段
		{"/app;jsessionid=SECRET123/home", "GET /app/home"},
		{"/;jsessionid=SECRET123", "GET /"},
		{"/auth/" + jwt, "GET /auth/***"},
		{"/files/0123456789abcdef0123456789abcdef", "GET /files/***"},
		{"/callback/Ab3xK9mPq2Rs7TvW1yZ4", "GET /callback/***"},
		{"/reset-password/Abc12345", "GET /reset-password/***"},
		{"/verify/9f8e7d6c/extraToken99", "GET /verify/***/***"},
		{"/webhooks/T0123456/B8901234/XyZ987654321", "GET /webhooks/***/***/***"},
		{"/bot123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw1/getMe", "GET /bot123456789:***/getMe"},
		{"/magic/a1b2c3d4", "GET /magic/***"},
		{"/invite/TeamCode99", "GET /invite/***"},
	}
	for _, tc := range cases {
		raw := []byte(`{"evidences":[{"http_request":{"http_method":"GET","url":{"path":"` + tc.in + `"}}}]}`)
		got := HTTPRequests(raw)
		if len(got) != 1 || got[0] != tc.want {
			t.Errorf("路径 %q：期望 %q，得到 %v", tc.in, tc.want, got)
		}
	}
}

// 事件原文会进研判上下文和详情页，令牌在入库前就要遮掉，合格与不合格的路径都一样
func TestConnectorPathRedactedBeforeStorage(t *testing.T) {
	for _, in := range []string{"/reset/Abc12345", "/reset/Abc12345?next=Zz998877", "https://a.example/reset/Abc12345#Zz998877"} {
		m := map[string]any{"path": in}
		extra := map[string]any{}
		if err := filter(m, fields{"path": "url_path"}, "", extra); err != nil {
			t.Fatal(err)
		}
		got := str(m["path"]) + str(extra["path"])
		if !strings.Contains(got, "/reset/***") || strings.Contains(got, "Abc12345") || strings.Contains(got, "Zz998877") {
			t.Errorf("%q 入库前没有遮干净：%q", in, got)
		}
	}
}
