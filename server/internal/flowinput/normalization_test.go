package flowinput

import (
	"bytes"
	"encoding/json"
	"maps"
	"math"
	"testing"
	"time"
)

func parseExport(t *testing.T, fields map[string]any) (Event, error) {
	t.Helper()
	base := map[string]any{
		"IPV4_SRC_ADDR": "192.0.2.1", "IPV4_DST_ADDR": "198.51.100.2",
		"FLOW_START_SEC": 1794000000, "PROTOCOL": 1,
	}
	maps.Copy(base, fields)
	data, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	return Parse("nprobe", data)
}

func TestFlowNormalization(t *testing.T) {
	t.Run("ipv6_fallback_with_portless_icmpv6", func(t *testing.T) {
		e, err := parseExport(t, map[string]any{"IPV4_SRC_ADDR": "0.0.0.0", "IPV4_DST_ADDR": "", "IPV6_SRC_ADDR": "2001:db8::1", "IPV6_DST_ADDR": "2001:db8::2", "PROTOCOL": 58})
		if err != nil || e.ConnTuple() != "icmpv6:[2001:db8::1]:0>[2001:db8::2]:0" {
			t.Fatalf("IPv6 会话元组 %q，错误 %v", e.ConnTuple(), err)
		}
	})
	t.Run("mapped_ipv4_matches_native_tuple", func(t *testing.T) {
		e, err := parseExport(t, map[string]any{"IPV4_SRC_ADDR": "::ffff:192.0.2.1", "PROTOCOL": "17", "L4_SRC_PORT": "65535", "L4_DST_PORT": 53})
		if err != nil || e.ConnTuple() != "udp:192.0.2.1:65535>198.51.100.2:53" {
			t.Fatalf("映射地址的会话元组 %q，错误 %v", e.ConnTuple(), err)
		}
	})
	t.Run("unknown_protocol_retains_number", func(t *testing.T) {
		e, err := parseExport(t, map[string]any{"PROTOCOL": 132})
		if err != nil || e.ProtocolNum != 132 || e.Protocol != "132" {
			t.Fatalf("协议号 %d，名称 %q，错误 %v", e.ProtocolNum, e.Protocol, err)
		}
	})
	t.Run("milliseconds_override_seconds", func(t *testing.T) {
		e, err := parseExport(t, map[string]any{"FLOW_START_MILLISECONDS": "1794000001456"})
		if err != nil || !e.Time.Equal(time.UnixMilli(1794000001456)) {
			t.Fatalf("流起始时间 %v，错误 %v", e.Time, err)
		}
	})
	t.Run("preserves_exact_counter_and_absent_direction", func(t *testing.T) {
		e, err := parseExport(t, map[string]any{"IN_BYTES": uint64(math.MaxUint64), "OUT_PKTS": "0"})
		want := map[string]uint64{"bytes_out": math.MaxUint64, "packets_in": 0}
		if err != nil || !maps.Equal(e.Traffic, want) {
			t.Fatalf("流量计数 %v，错误 %v", e.Traffic, err)
		}
	})
	for _, tc := range []struct {
		name   string
		fields map[string]any
	}{
		{"rejects_zoned_endpoint", map[string]any{"IPV4_SRC_ADDR": "", "IPV6_SRC_ADDR": "fe80::1%eth0"}},
		{"rejects_multicast_destination", map[string]any{"IPV4_DST_ADDR": "239.1.2.3"}},
		{"udp_requires_destination_port", map[string]any{"PROTOCOL": 17, "L4_SRC_PORT": 49152}},
		{"rejects_negative_counter", map[string]any{"IN_PKTS": -1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseExport(t, tc.fields); err == nil {
				t.Fatalf("接受了非法导出字段 %v", tc.fields)
			}
		})
	}
	t.Run("retransmit_has_same_raw_record", func(t *testing.T) {
		other := `{ "FLOW_ID":18446744073709551615, "FIRST_SWITCHED":1794000000, "PROTOCOL":6, "L4_DST_PORT":443, "L4_SRC_PORT":12345, "IPV4_DST_ADDR":"198.51.100.2", "IPV4_SRC_ADDR":"192.0.2.1" }`
		first, err := Parse("ntopng", []byte(flowJSON))
		if err != nil {
			t.Fatal(err)
		}
		second, err := Parse("ntopng", []byte(other))
		if err != nil || !bytes.Equal(first.Raw, second.Raw) || !bytes.Contains(second.Raw, []byte("18446744073709551615")) {
			t.Fatalf("两次上报的原文不同或流 ID 失真: %s / %s，错误 %v", first.Raw, second.Raw, err)
		}
	})
}
