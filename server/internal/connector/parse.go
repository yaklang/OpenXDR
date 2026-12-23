package connector

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"openxdr/server/internal/redact"
)

// ParseBatch 先校验整批；任一行失败都不返回可发布的事件。
func ParseBatch(body []byte, received time.Time) ([]Event, []LineError, error) {
	if len(body) == 0 || len(body) > MaxBatchBytes {
		return nil, nil, errors.New("the batch is empty or over 1 MiB")
	}
	body = bytes.TrimSuffix(body, []byte("\n"))
	if bytes.Count(body, []byte("\n")) >= MaxBatchEvents {
		return nil, nil, errors.New("the batch has more than 500 events")
	}
	var events []Event
	var bad []LineError
	line := 0
	for row := range bytes.SplitSeq(body, []byte("\n")) {
		line++
		row = bytes.TrimSuffix(row, []byte("\r"))
		e, err := parse(row, received)
		if err != nil {
			issue, _ := err.(LineError)
			issue.Line, issue.Message = line, err.Error()
			if issue.Code == "" {
				issue.Code = "invalid"
			}
			bad = append(bad, issue)
			if len(bad) == 50 {
				break
			}
			continue
		}
		events = append(events, e)
	}
	if len(bad) > 0 {
		return nil, bad, nil
	}
	return events, nil, nil
}

func parse(row []byte, received time.Time) (Event, error) {
	if len(row) > MaxEventBytes {
		return Event{}, LineError{Code: "too_large", Message: "the event is over 64 KiB"}
	}
	if !utf8.Valid(row) {
		return Event{}, errors.New("the event is not valid UTF-8")
	}
	digest := sha256.Sum256(row)
	obj, err := decode(row, 0)
	if err != nil {
		return Event{}, err
	}
	if len(str(object(obj["metadata"])["uid"])) > 256 {
		return Event{}, invalid("metadata.uid")
	}
	// 在清洗前核对原始标识符。入口限额不追溯拒收已入队的旧投影。
	if num(obj["class_uid"]) == ClassDetectionFinding {
		if evidence, _ := obj["evidences"].([]any); len(evidence) > 32 {
			return Event{}, invalid("evidences")
		}
		analytic := object(object(obj["finding_info"])["analytic"])
		if strings.ContainsFunc(str(analytic["uid"]), unicode.IsControl) {
			return Event{}, invalid("finding_info.analytic.uid")
		}
	}
	redact.Clean(obj)
	e, err := project(obj, received)
	if err != nil {
		return Event{}, err
	}
	if e.Fields, err = json.Marshal(obj); err != nil {
		return Event{}, err
	}
	if len(e.Fields) > 256<<10 {
		return Event{}, LineError{Code: "too_large", Message: "the event is over 256 KiB after mapping"}
	}
	// 投影会改写字段名（unmapped 用路径作键）。消费端按同一套规则还原，还原不了的必须在这里拒绝，
	// 收下就成了永远处理不掉的消息
	if _, _, err := Restore(e.Fields, received); err != nil {
		return Event{}, err
	}
	e.Digest = digest
	return e, nil
}

// Restore 从队列中的投影重新推导端点和告警；平台字段只由消费端写入。
// 投影可能因 JSON 转义和 unmapped 包装变长、变深，原始行大小限制只在入口执行。
func Restore(raw json.RawMessage, received time.Time) (Event, map[string]any, error) {
	m, err := decode(raw, -1)
	if err != nil {
		return Event{}, nil, err
	}
	if num(m["class_uid"]) == ClassDetectionFinding {
		delete(m, "src_endpoint")
		delete(m, "dst_endpoint")
	}
	e, err := project(m, received)
	if err != nil {
		return Event{}, nil, err
	}
	if len(e.Unmapped) > 0 {
		return Event{}, nil, errors.New("the stored projection has undeclared fields")
	}
	return e, m, nil
}

func decode(row []byte, depth int) (map[string]any, error) {
	d := json.NewDecoder(bytes.NewReader(row))
	d.UseNumber()
	value, err := readValue(d, depth)
	if err != nil {
		return nil, err
	}
	obj, ok := value.(map[string]any)
	if _, err = d.Token(); !ok || err != io.EOF {
		return nil, errors.New("each line must be exactly one JSON object")
	}
	return obj, nil
}

// 按 token 解码，防止重复键被覆盖、整数精度丢失或非法值进入 jsonb。
func readValue(d *json.Decoder, depth int) (any, error) {
	if depth > 32 {
		return nil, errors.New("JSON is nested more than 32 levels deep")
	}
	tok, err := d.Token()
	if err != nil {
		return nil, errors.New("malformed JSON")
	}
	switch v := tok.(type) {
	case json.Delim:
		if v == '{' {
			obj := map[string]any{}
			for d.More() {
				key, err := readValue(d, depth+1)
				if err != nil {
					return nil, err
				}
				k, ok := key.(string)
				if !ok {
					return nil, errors.New("object keys must be strings")
				}
				if redact.String(k) != k {
					return nil, errors.New("field names must not contain credentials")
				}
				if _, ok := obj[k]; ok {
					return nil, errors.New("the object has a duplicate key")
				}
				obj[k], err = readValue(d, depth+1)
				if err != nil {
					return nil, err
				}
			}
			if end, err := d.Token(); err == nil && end == json.Delim('}') {
				return obj, nil
			}
		}
		if v == '[' {
			arr := []any{}
			for d.More() {
				item, err := readValue(d, depth+1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, item)
			}
			if end, err := d.Token(); err == nil && end == json.Delim(']') {
				return arr, nil
			}
		}
		return nil, errors.New("unbalanced JSON brackets")
	case string:
		if strings.ContainsRune(v, 0) {
			return nil, errors.New("strings must not contain NUL")
		}
	case json.Number:
		if !strings.ContainsAny(string(v), ".eE") {
			n, err := v.Int64()
			if err != nil {
				return nil, errors.New("an integer is out of int64 range")
			}
			return n, nil
		}
		if i := strings.IndexAny(string(v), "eE"); i >= 0 {
			exp, err := strconv.Atoi(string(v)[i+1:])
			if err != nil || exp < -308 || exp > 308 {
				return nil, errors.New("an exponent is out of range")
			}
		}
		if _, err := v.Float64(); err != nil || len(v) > 64 {
			return nil, errors.New("a decimal is out of range")
		}
	}
	return tok, nil
}
