package connector

import (
	"cmp"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

func object(v any) map[string]any { m, _ := v.(map[string]any); return m }
func str(v any) string            { s, _ := v.(string); return s }
func num(v any) int64             { n, _ := v.(int64); return n }
func invalid(path string) error {
	return LineError{Field: path, Message: "missing, wrong type or invalid value"}
}

func clockAhead(field string) error {
	return LineError{Code: "clock_ahead", Field: field, Message: "the event time is more than five minutes ahead"}
}

func project(m map[string]any, received time.Time) (Event, error) {
	e := Event{ClassUID: int(num(m["class_uid"])), Unmapped: []string{}}
	schema := classes[e.ClassUID]
	if schema == nil {
		return e, invalid("class_uid")
	}
	extra := map[string]any{}
	if err := filter(m, schema, "", extra); err != nil {
		return e, err
	}
	if len(extra) > 0 {
		e.Unmapped = slices.Sorted(maps.Keys(extra))
		for k, v := range object(m["unmapped"]) {
			if _, exists := extra[k]; exists {
				return e, LineError{Field: "unmapped", Message: "a key in unmapped collides with the path of an unknown field"}
			}
			extra[k] = v
		}
		m["unmapped"] = extra
	}
	meta := object(m["metadata"])
	e.UID = str(meta["uid"])
	if e.UID == "" {
		return e, invalid("metadata.uid")
	}
	if meta["version"] != OCSFVersion {
		return e, invalid("metadata.version")
	}
	if object(meta["product"])["name"] == nil {
		return e, invalid("metadata.product.name")
	}
	for _, k := range []string{"category_uid", "activity_id", "type_uid", "severity_id", "time"} {
		if m[k] == nil {
			return e, invalid(k)
		}
	}
	if num(m["category_uid"]) != int64(e.ClassUID/1000) {
		return e, invalid("category_uid")
	}
	act, sev := num(m["activity_id"]), num(m["severity_id"])
	if !slices.Contains(activities[e.ClassUID], act) {
		return e, invalid("activity_id")
	}
	if num(m["type_uid"]) != int64(e.ClassUID*100)+act {
		return e, invalid("type_uid")
	}
	if sev < 0 || sev > 6 && sev != 99 {
		return e, invalid("severity_id")
	}
	e.Time = time.UnixMilli(num(m["time"])).UTC()
	if e.Time.Before(received.Add(-MaxAge)) {
		return e, LineError{Code: "expired", Field: "time", Message: "the event is older than seven days"}
	}
	if e.Time.After(received.Add(MaxSkew)) {
		return e, clockAhead("time")
	}
	e.EndTime = e.Time
	if m["end_time"] != nil {
		e.EndTime = time.UnixMilli(num(m["end_time"])).UTC()
		if e.EndTime.After(received.Add(MaxSkew)) {
			return e, clockAhead("end_time")
		}
		if e.EndTime.Before(e.Time) {
			return e, invalid("end_time")
		}
	}
	if e.ClassUID == ClassDetectionFinding {
		if err := e.finding(m); err != nil {
			return e, err
		}
	} else {
		e.ConnTuple = tuple(m)
	}
	e.SrcIP = str(object(m["src_endpoint"])["ip"])
	e.DstIP = str(object(m["dst_endpoint"])["ip"])
	if e.ClassUID != ClassDetectionFinding && e.SrcIP == "" && e.DstIP == "" {
		return e, invalid("src_endpoint.ip")
	}
	return e, nil
}

func (e *Event) finding(m map[string]any) error {
	info, dev := object(m["finding_info"]), object(m["device"])
	e.Device = Device{str(dev["uid"]), str(dev["hostname"]), str(dev["ip"])}
	if info["uid"] == nil {
		return invalid("finding_info.uid")
	}
	if title, ok := info["title"].(string); ok {
		words := strings.FieldsFunc(title, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) })
		if len(words) == 0 {
			return invalid("finding_info.title")
		}
		info["title"] = strings.Join(words, " ")
	}
	sev := num(m["severity_id"])
	if num(m["activity_id"]) == 1 && m["is_alert"] == true {
		analytic := object(info["analytic"])
		if analytic["uid"] == nil {
			return invalid("finding_info.analytic.uid")
		}
		if info["title"] == nil {
			return invalid("finding_info.title")
		}
		if sev == 0 || sev == 99 {
			return invalid("severity_id")
		}
		e.Finding = &Finding{str(info["uid"]), str(analytic["uid"]), str(info["title"]), min(5, int(sev))}
	}
	evidence, _ := m["evidences"].([]any)
	for _, item := range evidence {
		e.ContainerUID = cmp.Or(e.ContainerUID, str(object(object(item)["container"])["uid"]))
		ips, _ := object(object(item)["http_request"])["x_forwarded_for"].([]any)
		for _, ip := range ips {
			if !slices.Contains(e.Forwarded, str(ip)) {
				e.Forwarded = append(e.Forwarded, str(ip))
			}
		}
		if site := siteName(str(object(object(object(item)["http_request"])["url"])["hostname"])); site != "" && !slices.Contains(e.Sites, site) {
			e.Sites = append(e.Sites, site)
		}
	}
	for _, item := range evidence {
		ev := object(item)
		if ev["src_endpoint"] == nil && ev["dst_endpoint"] == nil {
			continue
		}
		for _, k := range []string{"src_endpoint", "dst_endpoint"} {
			if ev[k] != nil {
				m[k] = ev[k]
			}
		}
		e.ConnTuple = tuple(ev)
		break
	}
	e.Proxied = e.proxied(evidence)
	return nil
}

func tuple(m map[string]any) string {
	src, dst, info := object(m["src_endpoint"]), object(m["dst_endpoint"]), object(m["connection_info"])
	if src["ip"] == nil || dst["ip"] == nil || src["port"] == nil || dst["port"] == nil {
		return ""
	}
	protocol := strings.ToLower(str(info["protocol_name"]))
	if info["protocol_num"] != nil {
		n := num(info["protocol_num"])
		switch n {
		case 6:
			protocol = "tcp"
		case 17:
			protocol = "udp"
		case 1:
			protocol = "icmp"
		case 58:
			protocol = "icmpv6"
		default:
			protocol = strconv.FormatInt(n, 10)
		}
	} else if !slices.Contains([]string{"tcp", "udp", "icmp", "icmpv6"}, protocol) {
		return ""
	}
	addr := func(v map[string]any) string {
		return net.JoinHostPort(str(v["ip"]), strconv.FormatInt(num(v["port"]), 10))
	}
	return protocol + ":" + addr(src) + ">" + addr(dst)
}

var escapePath = strings.NewReplacer(`\`, `\\`, ".", `\.`, "[", `\[`, "]", `\]`)

func filter(m map[string]any, schema fields, prefix string, extra map[string]any) error {
	for k, v := range m {
		path := prefix + escapePath.Replace(k)
		spec, ok := schema[k]
		if !ok {
			extra[path] = v
			delete(m, k)
			continue
		}
		switch typ := spec.(type) {
		case fields:
			if object(v) == nil {
				return invalid(path)
			}
			if err := filter(object(v), typ, path+".", extra); err != nil {
				return err
			}
			switch k {
			case "query":
				if object(v)["hostname"] == nil {
					return invalid(path + ".hostname")
				}
			case "connection_info":
				if object(v)["direction_id"] == nil {
					return invalid(path + ".direction_id")
				}
			case "src_endpoint", "dst_endpoint":
				if len(object(v)) == 0 || len(object(v)) == 1 && object(v)["port"] != nil {
					return invalid(path)
				}
			}
		case array:
			items, ok := v.([]any)
			if !ok {
				return invalid(path)
			}
			for i, item := range items {
				p := fmt.Sprintf("%s[%d]", path, i)
				if object(item) == nil {
					return invalid(p)
				}
				if err := filter(object(item), fields(typ), p+".", extra); err != nil {
					return err
				}
				if k == "answers" && object(item)["rdata"] == nil {
					return invalid(p + ".rdata")
				}
				if len(object(item)) == 0 {
					return invalid(p)
				}
			}
		case string:
			if err := scalar(m, k, typ); err != nil {
				// 后来扩进白名单的辅助字段不合格时，按原来不认识字段收进 unmapped，不让已有接入方 400
				if typ == "posint" || typ == "method" || typ == "url_path" {
					// 坏路径也裁掉参数并遮掉令牌，不留进事件原文
					if raw, ok := v.(string); ok && typ == "url_path" {
						raw, _, _ = strings.Cut(raw, "?")
						raw, _, _ = strings.Cut(raw, "#")
						v = sanitizeURLPath(raw)
					}
					extra[path] = v
					delete(m, k)
					continue
				}
				return invalid(path)
			}
		}
	}
	return nil
}

func scalar(m map[string]any, k, typ string) error {
	v := m[k]
	switch typ {
	case "int", "posint", "port", "protocol", "direction":
		n, ok := v.(int64)
		if !ok || n < 0 || typ == "posint" && n < 1 || typ == "port" && n > 65535 || typ == "protocol" && n > 255 || typ == "direction" && n > 4 && n != 99 {
			return invalid(k)
		}
	case "method":
		s := str(v)
		if !validHTTPMethod(s) {
			return invalid(k)
		}
		m[k] = strings.ToUpper(s)
	case "url_path":
		if !validURLPath(str(v)) {
			return invalid(k)
		}
		// 事件原文会给研判 AI 和查看者看，入库前就遮掉令牌
		m[k] = sanitizeURLPath(str(v))
	case "object":
		if object(v) == nil {
			return invalid(k)
		}
	case "bool":
		if _, ok := v.(bool); !ok {
			return invalid(k)
		}
	case "ip":
		ip, err := netip.ParseAddr(str(v))
		if err != nil || ip.Zone() != "" {
			return invalid(k)
		}
		m[k] = ip.Unmap().String()
	case "ips":
		items, _ := v.([]any)
		if len(items) == 0 || len(items) > maxForwarded {
			return invalid(k)
		}
		for i, item := range items {
			ip, err := netip.ParseAddr(str(item))
			if err != nil || ip.Zone() != "" {
				return invalid(k)
			}
			items[i] = ip.Unmap().String()
		}
	default:
		if strings.TrimSpace(str(v)) == "" || typ == "uid" && len(str(v)) > 256 {
			return invalid(k)
		}
	}
	return nil
}
