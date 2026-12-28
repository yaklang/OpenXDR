package containment

import (
	"testing"

	"openxdr/server/ent"
	entcontainment "openxdr/server/ent/containment"
)

func TestPublic(t *testing.T) {
	for _, ip := range []string{"8.8.8.8", "203.0.113.7", "198.51.100.7", "192.0.2.7", "192.0.1.1", "198.20.0.1", "223.255.255.254", "2606:4700::1", "2001:4860:4860::8888", "2003::1"} {
		if !public(ip) {
			t.Errorf("%s 应算公网", ip)
		}
	}
	for _, ip := range []string{"0.1.2.3", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.1.1", "172.16.0.1", "192.0.0.8", "192.168.1.1", "198.18.0.1", "198.19.255.255",
		"224.0.0.1", "240.0.0.1", "255.255.255.255", "::", "::1", "::ffff:8.8.8.8", "64:ff9b::808:808", "fd00::1", "fe80::1", "ff02::1",
		"2001::1", "2001:1ff::1", "2001:db8::1", "2002:808:808::1", "4000::1", "", "example.com"} {
		if public(ip) {
			t.Errorf("%s 不应算公网", ip)
		}
	}
}

func TestOneLine(t *testing.T) {
	if got := OneLine(" a\r\nb\t\x1b[31mc\x00d\u2028e\u202ef\u200bg "); got != "a b [31mc d efg" {
		t.Fatalf("%q", got)
	}
}

func TestReceiptCodes(t *testing.T) {
	for _, kind := range []string{KindBlockAddress, KindUnblockAddress} {
		for _, outcome := range []string{"failed", "unsupported"} {
			for _, code := range []string{"applied", "already_blocked", "removed", "already_absent"} {
				if (Receipt{Outcome: outcome, Code: code}).validate(kind) == nil {
					t.Errorf("%s 不能用成功码 %s", outcome, code)
				}
			}
		}
		for _, r := range []Receipt{{Outcome: "unsupported", Code: "unsupported"}, {Outcome: "unsupported"}, {Outcome: "failed", Code: "internal"}} {
			if err := r.validate(kind); err != nil {
				t.Errorf("%+v 应有效：%v", r, err)
			}
		}
	}
}

func TestApproved(t *testing.T) {
	for state, want := range map[entcontainment.State]bool{
		entcontainment.StatePending: true, entcontainment.StateActive: true, entcontainment.StateExecuted: true,
		entcontainment.StateSkipped: false, entcontainment.StateHeld: false, entcontainment.StateDeclined: false, entcontainment.StateFailed: false, entcontainment.StateProposed: false,
	} {
		if Approved(&ent.Containment{State: state}) != want {
			t.Errorf("%s 应为 %v", state, want)
		}
	}
	if Approved(nil) {
		t.Error("空记录不算批准")
	}
}
