package connector

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"openxdr/server/internal/redact"
)

// ParseBatch 先校验整批；任一行失败都不返回可发布的事件。
func ParseBatch(body []byte, received time.Time) ([]Event, []LineError, error) {
	if len(body) == 0 || len(body) > MaxBatchBytes {
		return nil, nil, errors.New("批次为空或超过 1 MiB")
	}
	body = bytes.TrimSuffix(body, []byte("\n"))
	if bytes.Count(body, []byte("\n")) >= MaxBatchEvents {
		return nil, nil, errors.New("批次超过 500 条")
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
		return Event{}, errors.New("单条事件超过 64 KiB")
	}
	if !utf8.Valid(row) {
		return Event{}, errors.New("事件必须是合法 UTF-8")
	}
	d := json.NewDecoder(bytes.NewReader(row))
	d.UseNumber()
	value, err := readValue(d, 0)
	if err != nil {
		return Event{}, err
	}
	obj, ok := value.(map[string]any)
	if _, err = d.Token(); !ok || err != io.EOF {
		return Event{}, errors.New("每行必须恰好是一个 JSON 对象")
	}
	digest := sha256.Sum256(row)
	redact.Clean(obj)
	e, err := project(obj, received)
	e.Digest = digest
	return e, err
}

// 按 token 解码，防止重复键被覆盖、整数精度丢失或非法值进入 jsonb。
func readValue(d *json.Decoder, depth int) (any, error) {
	if depth > 32 {
		return nil, errors.New("JSON 嵌套超过 32 层")
	}
	tok, err := d.Token()
	if err != nil {
		return nil, errors.New("JSON 格式错误")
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
					return nil, errors.New("对象键必须是字符串")
				}
				if _, ok := obj[k]; ok {
					return nil, errors.New("对象包含重复键")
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
		return nil, errors.New("JSON 括号不匹配")
	case string:
		if strings.ContainsRune(v, 0) {
			return nil, errors.New("字符串不能含 NUL")
		}
	case json.Number:
		if !strings.ContainsAny(string(v), ".eE") {
			n, err := v.Int64()
			if err != nil {
				return nil, errors.New("整数超出 int64 范围")
			}
			return n, nil
		}
		if _, err := v.Float64(); err != nil || len(v) > 64 {
			return nil, fmt.Errorf("小数超出范围")
		}
	}
	return tok, nil
}
