package connector

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"
)

type fields map[string]any

var endpoint = fields{"ip": "ip", "hostname": "string", "port": "port", "uid": "string"}
var common = fields{
	"class_uid": "int", "category_uid": "int", "activity_id": "int", "type_uid": "int", "severity_id": "int", "time": "int", "end_time": "int", "message": "string",
	"metadata": fields{"uid": "uid", "version": "string", "product": fields{"name": "string", "vendor_name": "string", "version": "string", "uid": "string"}, "log_name": "string", "correlation_uid": "string"},
}
var classes = map[int]fields{
	ClassDetectionFinding: {
		"is_alert": "bool", "finding_info": fields{"uid": "uid", "title": "string", "desc": "string", "analytic": fields{"uid": "uid", "name": "string", "type_id": "int"}},
		"device":    fields{"uid": "uid", "ip": "ip", "hostname": "uid", "name": "string"},
		"evidences": []fields{{"src_endpoint": endpoint, "dst_endpoint": endpoint, "process": fields{"name": "string", "pid": "int", "cmd_line": "string", "uid": "string"}, "container": fields{"name": "string", "uid": "string"}, "file": fields{"name": "string", "path": "string"}, "user": fields{"name": "string", "uid": "string"}}},
	},
	ClassNetworkActivity: {"traffic": fields{"bytes": "int", "bytes_in": "int", "bytes_out": "int", "packets": "int", "packets_in": "int", "packets_out": "int"}},
	ClassDNSActivity:     {"query": fields{"hostname": "string", "type": "string", "class": "string"}, "answers": []fields{{"rdata": "string", "type": "string", "hostname": "string", "ttl": "int", "class": "string"}}, "rcode_id": "int", "rcode": "string"},
}

func init() {
	for id, f := range classes {
		maps.Copy(f, common)
		if id != ClassDetectionFinding {
			f["src_endpoint"], f["dst_endpoint"] = endpoint, endpoint
			f["connection_info"] = fields{"direction_id": "int", "protocol_name": "string", "protocol_num": "int", "uid": "string"}
		}
	}
}

func object(v any) map[string]any { m, _ := v.(map[string]any); return m }
func str(v any) string            { s, _ := v.(string); return s }
func num(v any) int64             { n, _ := v.(int64); return n }
func invalid(path string) error {
	return LineError{Field: path, Message: "缺失、类型错误或取值不合法"}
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
		m["unmapped"] = extra
		e.Unmapped = slices.Sorted(maps.Keys(extra))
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
	if act < 0 || act > 99 {
		return e, invalid("activity_id")
	}
	if num(m["type_uid"]) != int64(e.ClassUID*100)+act {
		return e, invalid("type_uid")
	}
	if sev < 0 || sev > 6 && sev != 99 {
		return e, invalid("severity_id")
	}
	e.Time = time.UnixMilli(num(m["time"])).UTC()
	if e.Time.Before(received.Add(-MaxAge)) || e.Time.After(received.Add(MaxSkew)) {
		return e, invalid("time")
	}
	e.EndTime = e.Time
	if m["end_time"] != nil {
		e.EndTime = time.UnixMilli(num(m["end_time"])).UTC()
		if e.EndTime.Before(e.Time) || e.EndTime.After(received.Add(MaxSkew)) {
			return e, invalid("end_time")
		}
	}
	if e.ClassUID == ClassDetectionFinding {
		info, dev := object(m["finding_info"]), object(m["device"])
		e.Device = Device{str(dev["uid"]), str(dev["hostname"]), str(dev["ip"])}
		if info["uid"] == nil {
			return e, invalid("finding_info.uid")
		}
		if act == 1 && m["is_alert"] == true {
			analytic := object(info["analytic"])
			if analytic["uid"] == nil {
				return e, invalid("finding_info.analytic.uid")
			}
			if info["title"] == nil {
				return e, invalid("finding_info.title")
			}
			if sev == 0 || sev == 99 {
				return e, invalid("severity_id")
			}
			e.Finding = &Finding{str(info["uid"]), str(analytic["uid"]), str(info["title"]), min(5, int(sev))}
		}
		evidence, _ := m["evidences"].([]any)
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
			break
		}
	}
	e.SrcIP = str(object(m["src_endpoint"])["ip"])
	e.DstIP = str(object(m["dst_endpoint"])["ip"])
	if e.ClassUID != ClassDetectionFinding && e.SrcIP == "" && e.DstIP == "" {
		return e, invalid("src_endpoint.ip")
	}
	var err error
	e.Fields, err = json.Marshal(m)
	return e, err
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
		case []fields:
			items, ok := v.([]any)
			if !ok {
				return invalid(path)
			}
			for i, item := range items {
				p := fmt.Sprintf("%s[%d]", path, i)
				if object(item) == nil {
					return invalid(p)
				}
				if err := filter(object(item), typ[0], p+".", extra); err != nil {
					return err
				}
			}
		case string:
			switch typ {
			case "int", "port":
				n, ok := v.(int64)
				if !ok || typ == "port" && (n < 0 || n > 65535) {
					return invalid(path)
				}
			case "bool":
				if _, ok := v.(bool); !ok {
					return invalid(path)
				}
			case "ip":
				ip, err := netip.ParseAddr(str(v))
				if err != nil || ip.Zone() != "" {
					return invalid(path)
				}
				m[k] = ip.Unmap().String()
			default:
				if strings.TrimSpace(str(v)) == "" || typ == "uid" && len(str(v)) > 256 {
					return invalid(path)
				}
			}
		}
	}
	return nil
}
