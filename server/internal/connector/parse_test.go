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
