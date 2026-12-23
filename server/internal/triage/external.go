package triage

import (
	"context"
	"encoding/json"
	"maps"
	"strings"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/alert"
	"openxdr/server/internal/connector"
)

// externalField 结论里的平台字段：得出它时模型看过第三方连接器提交的内容，自动处置见到就只提出、不执行。
// 只由平台写入，模型输出里的同名字段一律丢弃；没有这个字段的旧结论按没有处理
const externalField = "external_evidence"

// brief 事件交给模型的唯一出口：上下文与各查询工具都经过这里，连接器事件在这里记下
func (e *Engine) brief(ev *ent.Event, limit int) eventBrief {
	e.noteExternal(ev.Source == connector.Source)
	return briefLimit(ev, limit)
}

// noteExternal 记下本轮模型看过连接器内容，一旦记下本轮不再清除
func (e *Engine) noteExternal(seen bool) {
	if !seen {
		return
	}
	if e.scopeMu != nil {
		e.scopeMu.Lock()
		defer e.scopeMu.Unlock()
	}
	e.externalSeen = true
}

func (e *Engine) sawExternal() bool {
	if e.scopeMu != nil {
		e.scopeMu.Lock()
		defer e.scopeMu.Unlock()
	}
	return e.externalSeen
}

// noteExternalIncidents 这些 incident 的标题、图与规则要交给模型：其中有连接器告警就记下
func (e *Engine) noteExternalIncidents(ctx context.Context, ids ...uuid.UUID) error {
	seen, err := e.DB.Alert.Query().Where(alert.IncidentIDIn(ids...), alert.IntegrationIDNotNil()).Exist(ctx)
	if err != nil {
		return err
	}
	e.noteExternal(seen)
	return nil
}

// withExternal 给主研判的结论打标：先丢掉模型自己写的（JSON 解码不分大小写，变体也算），再按平台记录写
func (e *Engine) withExternal(verdict json.RawMessage) json.RawMessage {
	var obj map[string]json.RawMessage
	if json.Unmarshal(verdict, &obj) != nil || obj == nil {
		return verdict
	}
	maps.DeleteFunc(obj, func(k string, _ json.RawMessage) bool { return strings.EqualFold(k, externalField) })
	if e.sawExternal() {
		obj[externalField] = json.RawMessage("true")
	}
	out, err := json.Marshal(obj)
	if err != nil {
		return verdict
	}
	return out
}

// externalVerdict 结论带有连接器标记
func externalVerdict(verdict json.RawMessage) bool {
	var v struct {
		External bool `json:"external_evidence"`
	}
	return json.Unmarshal(verdict, &v) == nil && v.External
}
