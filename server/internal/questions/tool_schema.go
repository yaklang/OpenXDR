package questions

// AskControllerToolName 全局共享的自治总控提问工具名，由 agentchat 与 triage 按会话隔离派发。
const AskControllerToolName = "ask_controller"

// AskControllerToolDescription 自治总控提问工具的统一描述。
// triage 与 agentchat 各自按会话类型执行独立鉴权与参数约束：
// 研判会话自动绑定当前事件并拒绝 finding_id / incident_id；对话与任务会话按组校验。
const AskControllerToolDescription = "向自治总控提问归属、授权、策略或权限类问题（这把钥匙是谁的、这个域名或地址是否在授权范围、这类操作按什么规矩办、有没有权限做）。" +
	"总控先在权威事实、平台指令与运维意图里确定性查找：答得出返回 answered 与依据编号（F-/C-），按依据继续，不要再找人；" +
	"答不了返回 queued 与问题编号（Q-），同一主题的问题会合并，管理员在控制台作答一次后关联待办自动解除阻塞重新排队、关联事件按新事实重审。" +
	"subject.kind：key 公钥指纹（SHA256:…）/ ip 地址或网段 / asset 主机 UUID / domain 域名 / change 主机 UUID 上的一项具体变更（须带 change_key，附 at 发生时刻可核对平台指令）。" +
	"finding_id 与 incident_id 仅用于对话或定时任务会话（事件研判会话由服务端自动绑定当前事件，禁止传入这两个字段）；待办标 blocker=manual_business_decision 前必须先带 finding_id 提问并进入 queued。"

// AskControllerToolParameters 返回 ask_controller 工具的统一 JSON Schema（副本，可安全修改）。
func AskControllerToolParameters() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"type": map[string]any{
				"type":        "string",
				"enum":        []string{"owner", "authorization", "policy", "permission"},
				"description": "问题类型：owner 归属 / authorization 授权 / policy 策略 / permission 权限",
			},
			"subject": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"kind": map[string]any{
						"type":        "string",
						"enum":        []string{"key", "ip", "asset", "domain", "change"},
						"description": "对象类型：key 公钥指纹 / ip 地址或网段 / asset 主机 UUID / domain 域名 / change 主机具体变更",
					},
					"value": map[string]any{
						"type":        "string",
						"minLength":   1,
						"maxLength":   300,
						"description": "对象值（asset/change 须为本组主机 UUID）",
					},
				},
				"required":             []string{"kind", "value"},
				"additionalProperties": false,
			},
			"question": map[string]any{
				"type":        "string",
				"minLength":   1,
				"maxLength":   500,
				"description": "用一句话说明要确认什么、证据在哪（供管理员核对）",
			},
			"change_key": map[string]any{
				"type":        "string",
				"pattern":     "^[a-z0-9][a-z0-9._-]{0,63}$",
				"description": "subject.kind=change 时必填：该项具体变更的稳定标识（如 deploy-nginx-conf）",
			},
			"finding_id": map[string]any{
				"type":        "string",
				"format":      "uuid",
				"description": "仅对话/定时任务会话可用：关联的运维待办 UUID（事件研判会话禁止传入）",
			},
			"incident_id": map[string]any{
				"type":        "string",
				"format":      "uuid",
				"description": "仅对话/定时任务会话可用：关联的安全事件 UUID（事件研判会话禁止传入）",
			},
			"at": map[string]any{
				"type":        "string",
				"format":      "date-time",
				"description": "可选：变更发生时刻（RFC3339），便于总控按时间核对平台指令",
			},
		},
		"required":             []string{"type", "subject", "question"},
		"additionalProperties": false,
	}
}
