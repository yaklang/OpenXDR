package grpcsvc

import (
	"encoding/json"

	"openxdr/server/internal/redact"
)

// 清洗原始事件 JSON 里的每个字符串：
//   - 剥掉 NUL：jsonb 不接受 \u0000（SQLSTATE 22P05），一条带 NUL 的脏事件会让整个批量插入失败，
//     agent 重连后重放同一批又失败，事件管道被无限毒化。采集端已尽量在源头剥除，这里是最后一道。
//   - 抹掉凭据：入库、检测与送模型用的都是这一份，见 redact。
func sanitizeRawJSON(raw json.RawMessage) json.RawMessage {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return json.RawMessage("{}")
	}
	v = redact.Clean(v)
	out, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage("{}")
	}
	return out
}
