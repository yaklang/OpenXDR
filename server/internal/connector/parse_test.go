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
