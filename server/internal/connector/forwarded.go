package connector

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
)

// maxForwarded 一条证据里转发链最长多少跳
const maxForwarded = 16

// SourceSQL 事件 e 里是谁发的请求：经可信网关转发的取网关写的访客地址（见 ingest 的 visitor），其余取连接来源
const SourceSQL = `COALESCE(e.raw #>> '{metadata,visitor_ip}', e.raw #>> '{src_endpoint,ip}')`

// directionLateral OCSF direction_id：内部主机连内部主机，来源是发起方
const directionLateral = 3

// proxied 代理替访客向内网发起的 TCP 请求里，代理写的访客地址；写了不止一个就说不清是谁写的，返回空
func (e *Event) proxied(evidence []any) string {
	if len(evidence) != 1 || len(e.Forwarded) != 1 || !strings.HasPrefix(e.ConnTuple, "tcp:") {
		return ""
	}
	info := object(object(evidence[0])["connection_info"])
	ip, err := netip.ParseAddr(e.Forwarded[0])
	if err != nil || ip.Zone() != "" || info["direction_id"] == nil || num(info["direction_id"]) != directionLateral {
		return ""
	}
	return ip.Unmap().String()
}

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

// Sites 告警事件里请求访问的网站（evidences[].http_request.url.hostname）。一台 WAF 或反向代理后面有很多网站，
// 靠它看出打的是哪个。名字多半取自访客写的 Host 头，只作线索，不用于归属、情报匹配或自动处置。
func Sites(raw json.RawMessage) []string {
	var ev struct {
		Evidences []struct {
			HTTP struct {
				URL struct {
					Hostname string `json:"hostname"`
				} `json:"url"`
			} `json:"http_request"`
		} `json:"evidences"`
	}
	if json.Unmarshal(raw, &ev) != nil {
		return nil
	}
	var out []string
	for _, item := range ev.Evidences {
		if s := siteName(item.HTTP.URL.Hostname); s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

func siteName(s string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
}
