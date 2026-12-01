package agentchat

import (
	"encoding/json"
	"time"
)

// unknownResult 没有结果的工具调用补上的说明：动作可能已经执行，不能重试
const unknownResult = "本轮已中断，未取得这个工具调用的完整结果；不代表动作没有执行。先核对已有指令记录和副作用，禁止自动重试"

// call 一次工具调用
type call struct{ ID, Name string }

// historyMessage 整理历史只用到的字段
type historyMessage struct {
	Role       string          `json:"role"`
	StopReason string          `json:"stopReason"`
	ToolCallID string          `json:"toolCallId"`
	Content    json.RawMessage `json:"content"`
}

// incomplete 出错或中断的半截回复：pi-ai 不会把它发给模型，里面的工具调用也没有执行过
func (m historyMessage) incomplete() bool {
	return m.Role == "assistant" && (m.StopReason == "error" || m.StopReason == "aborted")
}

// calls 回复里的工具调用；旧记录的 content 可能是纯文本，没有调用
func (m historyMessage) calls() []call {
	var blocks []struct {
		Type string `json:"type"`
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if m.Role != "assistant" || json.Unmarshal(m.Content, &blocks) != nil {
		return nil
	}
	var out []call
	for _, b := range blocks {
		if b.Type == "toolCall" {
			out = append(out, call{b.ID, b.Name})
		}
	}
	return out
}

func unknownResultFor(c call, at time.Time) (json.RawMessage, error) {
	return json.Marshal(map[string]any{
		"role": "toolResult", "toolCallId": c.ID, "toolName": c.Name, "isError": true, "timestamp": at.UnixMilli(),
		"content": []map[string]string{{"type": "text", "text": unknownResult}},
	})
}

// repair 把入库的历史整理成可以续写的：去掉半截回复和对不上调用的结果，每个工具调用紧跟一条结果，
// 没有的补上 unknownResult。不整理的话，pi-ai 会自己补一句没有「禁止重试」的空结果，
// 孤立或重复的结果还会让模型接口拒绝请求，会话再也续不下去。只改发给模型的内容，库里的记录不动
func repair(messages []json.RawMessage) ([]json.RawMessage, error) {
	out := make([]json.RawMessage, 0, len(messages))
	var pending []call
	settle := func() error {
		for _, c := range pending {
			raw, err := unknownResultFor(c, time.Now())
			if err != nil {
				return err
			}
			out = append(out, raw)
		}
		pending = nil
		return nil
	}
	for _, raw := range messages {
		var m historyMessage
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, err
		}
		switch {
		case m.incomplete():
			continue
		case m.Role == "toolResult":
			i := indexCall(pending, m.ToolCallID)
			if i < 0 {
				continue
			}
			pending = append(pending[:i:i], pending[i+1:]...)
		default:
			if err := settle(); err != nil {
				return nil, err
			}
			pending = m.calls()
		}
		out = append(out, raw)
	}
	return out, settle()
}

func indexCall(calls []call, id string) int {
	for i, c := range calls {
		if c.ID == id {
			return i
		}
	}
	return -1
}
