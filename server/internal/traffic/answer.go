package traffic

import (
	"bytes"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"openxdr/server/internal/containment"
	"openxdr/server/internal/redact"
)

type Answer struct {
	Truncated bool
	Items     []any
	// Requests 只有 activity 才有
	Requests containment.Requests
}

var fieldNames = map[string][]string{
	"dns":      {"query", "type", "answers", "rcode"},
	"http":     {"method", "host", "path", "status", "userAgent", "requestBytes", "responseBytes"},
	"tls":      {"serverName", "version", "ja3", "ja4", "ja3s", "certificateSubject", "certificateIssuer"},
	"ssh":      {"clientVersion", "serverVersion", "hostKeyFingerprint"},
	"smb":      {"operation", "share", "fileName", "status"},
	"kerberos": {"messageType", "client", "service", "error"},
	"ntlm":     {"user", "domain", "workstation", "targetName"},
}

func clean(s, token string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
	if token != "" {
		s = strings.ReplaceAll(s, token, redact.Mask)
	}
	return redact.String(s)
}

// Shorten 把给人看的文本截到 300 字节。研判侧还要再脱敏一遍，先截断会把口令截得认不出来，所以不放进 clean
func Shorten(v any) any {
	switch val := v.(type) {
	case string:
		if len(val) <= 300 {
			return val
		}
		i := 300
		for !utf8.RuneStart(val[i]) {
			i--
		}
		return val[:i]
	case []any:
		for i := range val {
			val[i] = Shorten(val[i])
		}
	case map[string]any:
		for k := range val {
			val[k] = Shorten(val[k])
		}
	}
	return v
}

func integer(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := n.Int64()
	return i, err == nil
}

func cleanField(v any, path bool, token string) (any, bool) {
	switch val := v.(type) {
	case string:
		if path {
			if i := strings.IndexAny(val, "?#"); i >= 0 {
				val = val[:i]
			}
		}
		return clean(val, token), true
	case bool:
		return val, true
	case []any:
		val = val[:min(len(val), 50)]
		for i, item := range val {
			s, ok := item.(string)
			if !ok {
				return nil, false
			}
			val[i], _ = cleanField(s, path, token)
		}
		return val, true
	default:
		return integer(v)
	}
}

func endpoint(v any) (map[string]any, bool) {
	m, _ := v.(map[string]any)
	s, _ := m["ip"].(string)
	ip := address(s)
	if !ip.IsValid() {
		return nil, false
	}
	out := map[string]any{"ip": ip.String()}
	if p, ok := m["port"]; ok {
		n, valid := integer(p)
		if !valid || n < 0 || n > 65535 {
			return nil, false
		}
		out["port"] = n
	}
	return out, true
}

func (q Query) match(src, dst string) bool {
	target := address(q.Address)
	return address(src) == target && (q.Peer == "" || address(dst) == address(q.Peer))
}

func (q Query) item(m map[string]any, token string) (map[string]any, bool) {
	src, ok := endpoint(m["source"])
	dst, ok2 := endpoint(m["destination"])
	if !ok || !ok2 {
		return nil, false
	}
	a, b := src["ip"].(string), dst["ip"].(string)
	if !q.match(a, b) && !q.match(b, a) {
		return nil, false
	}
	out := map[string]any{"source": src, "destination": dst}
	keys := []string{"id", "communityId", "protocol", "transport"}
	if q.View == "sessions" {
		keys = append(keys, "closeReason")
	}
	for _, k := range keys {
		v, exists := m[k]
		if !exists {
			continue
		}
		s, valid := v.(string)
		if !valid || k == "id" && utf8.RuneCountInString(s) > 128 || k == "communityId" && utf8.RuneCountInString(s) > 64 {
			return nil, false
		}
		out[k] = clean(s, token)
	}
	if out["id"] == nil || out["id"] == "" || q.Protocol != "" && m["protocol"] != q.Protocol || q.CommunityID != "" && m["communityId"] != q.CommunityID {
		return nil, false
	}
	if q.View == "sessions" {
		return out, q.session(m, out)
	}
	return out, q.record(m, out, token)
}

func timestamp(v any) (time.Time, error) {
	s, _ := v.(string)
	var ts time.Time
	err := ts.UnmarshalText([]byte(s))
	return ts, err
}

func (q Query) session(m, out map[string]any) bool {
	start, err := timestamp(m["start"])
	end, err2 := timestamp(m["end"])
	if err != nil || err2 != nil || end.Before(start) || end.Before(q.From) || start.After(q.To) || out["transport"] == nil || out["transport"] == "" {
		return false
	}
	out["start"], out["end"] = start, end
	for _, key := range []string{"bytesToDestination", "bytesToSource", "packetsToDestination", "packetsToSource"} {
		if v, exists := m[key]; exists {
			n, ok := integer(v)
			if !ok || n < 0 {
				return false
			}
			out[key] = n
		}
	}
	return true
}

func (q Query) record(m, out map[string]any, token string) bool {
	t, err := timestamp(m["time"])
	if err != nil || t.Before(q.From) || t.After(q.To) || out["protocol"] == nil || out["protocol"] == "" {
		return false
	}
	out["time"] = t
	raw, exists := m["fields"]
	if !exists {
		return true
	}
	fields, ok := raw.(map[string]any)
	if !ok {
		return false
	}
	protocol := out["protocol"].(string)
	filtered := map[string]any{}
	for k, v := range fields {
		if !slices.Contains(fieldNames[protocol], k) {
			continue
		}
		value, valid := cleanField(v, protocol == "http" && k == "path", token)
		if !valid {
			return false
		}
		filtered[k] = value
	}
	if len(filtered) > 0 {
		out["fields"] = filtered
	}
	return true
}

// 只从白名单重建结果。UseNumber 避免大整数经 float64 丢精度。
func (q Query) decode(body []byte, token string) (Answer, string) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var m map[string]any
	if !utf8.Valid(body) || dec.Decode(&m) != nil || dec.Decode(new(any)) != io.EOF || m["version"] != json.Number("1") {
		return Answer{}, "invalid_answer"
	}
	truncated, ok := m["truncated"].(bool)
	if q.View == "activity" {
		found, valid := q.requests(m["activity"])
		if !ok || !valid {
			return Answer{}, "invalid_answer"
		}
		found.Partial = truncated
		return Answer{Truncated: truncated, Requests: found}, ""
	}
	items, list := m[q.View].([]any)
	_, sessions := m["sessions"]
	_, records := m["records"]
	if !ok || !list || sessions == records || len(items) > q.Limit {
		return Answer{}, "invalid_answer"
	}
	for i, v := range items {
		row, _ := v.(map[string]any)
		item, valid := q.item(row, token)
		if !valid {
			return Answer{}, "invalid_answer"
		}
		items[i] = item
	}
	return Answer{Truncated: truncated, Items: items}, ""
}

func (q Query) requests(v any) (out containment.Requests, ok bool) {
	m, ok := v.(map[string]any)
	if !ok {
		return out, false
	}
	for key, dst := range map[string]**containment.RequestCount{"direct": &out.Direct, "forwarded": &out.ViaGateway} {
		if part, exists := m[key]; exists {
			if *dst, ok = q.count(part); !ok {
				return out, false
			}
		}
	}
	return out, len(q.Via) > 0 || out.ViaGateway == nil
}

func (q Query) count(v any) (*containment.RequestCount, bool) {
	m, _ := v.(map[string]any)
	c := &containment.RequestCount{}
	for key, dst := range map[string]*int64{"requests": &c.Requests, "paths": &c.Paths, "sites": &c.Sites,
		"status2xx": &c.Status2xx, "status3xx": &c.Status3xx, "status4xx": &c.Status4xx, "status5xx": &c.Status5xx} {
		n, ok := integer(m[key])
		if !ok || n < 0 {
			return nil, false
		}
		*dst = n
	}
	var err, err2 error
	c.First, err = timestamp(m["first"])
	c.Last, err2 = timestamp(m["last"])
	if err != nil || err2 != nil || c.First.Before(q.From) || c.Last.Before(c.First) || c.Last.After(q.To) || c.Requests == 0 {
		return nil, false
	}
	// 逐个减，别让超大的数加溢出
	rest := c.Requests
	for _, n := range []int64{c.Status2xx, c.Status3xx, c.Status4xx, c.Status5xx} {
		if rest -= n; rest < 0 {
			return nil, false
		}
	}
	return c, true
}
