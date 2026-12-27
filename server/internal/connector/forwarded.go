package connector

import (
	"encoding/json"
	"net/netip"
	"slices"
)

// maxForwarded 一条证据里转发链最长多少跳
const maxForwarded = 16

// ForwardedFor 告警事件里代理请求头所报的来源地址（evidences[].http_request.x_forwarded_for）。
// 两端地址只到代理为止时，它指出是谁发的请求；但请求头可以伪造，只作线索，不用于归属、关联或自动处置。
// 事件原文不可信，解析不了就当没有。
func ForwardedFor(raw json.RawMessage) []string {
	var ev struct {
		Evidences []struct {
			HTTP struct {
				XFF []string `json:"x_forwarded_for"`
			} `json:"http_request"`
		} `json:"evidences"`
	}
	if json.Unmarshal(raw, &ev) != nil {
		return nil
	}
	var out []string
	for _, item := range ev.Evidences {
		for _, s := range item.HTTP.XFF {
			ip, err := netip.ParseAddr(s)
			if err != nil || ip.Zone() != "" || len(out) == maxForwarded {
				continue
			}
			if s = ip.Unmap().String(); !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
	}
	return out
}
