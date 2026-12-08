package triage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent/alert"
	"openxdr/server/ent/asset"
	"openxdr/server/ent/question"
	"openxdr/server/internal/facts"
	"openxdr/server/internal/questions"
)

const (
	// maxTriageNewQuestions 单次研判最多新开 3 个待答问题（合并进已有问题不计入），防止刷屏待答队列。
	maxTriageNewQuestions = 3

	askControllerDescription = "向自治总控提问归属、授权、策略或权限类问题（这把公钥是谁的、这个域名或 IP 是否在授权范围、某主机上具体变更是否获批）。" +
		"总控先在权威事实库、平台指令与运维意图里做确定性查找：答得出直接返回 answered 与权威引用（F-/C-），按依据继续研判；" +
		"答不了则按（类型、主题）去重合并入总控待答问题队列并返回 queued 与编号（Q-），管理员作答一次后平台将自动按新事实重审。" +
		"仅在事件存在未决的归属或授权关键缺口且上下文未给出权威事实时调用；Groups/Assets/Incident 均由服务端按当前事件强制绑定。"
)

var askControllerParameters = map[string]any{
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
					"description": "对象值（asset/change 须为本事件组内主机 UUID）",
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
		"at": map[string]any{
			"type":        "string",
			"format":      "date-time",
			"description": "可选：变更发生时刻（RFC3339），便于总控按时间核对平台指令",
		},
	},
	"required":             []string{"type", "subject", "question"},
	"additionalProperties": false,
}

func (e *Engine) toolAskController(ctx context.Context, args string) (any, error) {
	if err := e.checkInvestigationScope(ctx); err != nil {
		return nil, err
	}
	if e.investigationID == uuid.Nil {
		return nil, errors.New("ask_controller 未绑定当前安全事件")
	}

	var body struct {
		Type    string `json:"type"`
		Subject struct {
			Kind  string `json:"kind"`
			Value string `json:"value"`
		} `json:"subject"`
		Question  string     `json:"question"`
		ChangeKey string     `json:"change_key"`
		At        *time.Time `json:"at"`
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(args)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		return nil, fmt.Errorf("ask_controller 参数非法: %w", err)
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return nil, errors.New("ask_controller 参数包含额外内容")
	}
	if body.Subject.Kind == "rule" || body.Subject.Kind == "fact" {
		return nil, errors.New("subject.kind 只能是 key / ip / asset / domain / change")
	}
	if strings.TrimSpace(body.Question) == "" {
		return nil, errors.New("question 不能为空")
	}
	if body.ChangeKey != "" && body.Subject.Kind != "change" {
		return nil, errors.New("change_key 只用于 subject.kind=change")
	}

	// 从完整事件关联资产重新派生权威 Groups 与 Assets，不接受模型自报。
	hosts, err := e.DB.Asset.Query().
		Where(asset.HasAlertsWith(alert.IncidentIDEQ(e.investigationID))).
		Select(asset.FieldID, asset.FieldGroupID).
		All(ctx)
	if err != nil {
		return nil, err
	}
	if len(hosts) == 0 {
		return nil, errNoInvestigationAssets
	}
	var groups []uuid.UUID
	assets := make([]uuid.UUID, 0, len(hosts))
	for _, h := range hosts {
		assets = append(assets, h.ID)
		if h.GroupID != nil && !slices.Contains(groups, *h.GroupID) {
			groups = append(groups, *h.GroupID)
		}
	}

	req := questions.Request{
		Kind:        body.Type,
		SubjectKind: body.Subject.Kind,
		Subject:     body.Subject.Value,
		At:          body.At,
		Groups:      groups,
		Assets:      assets,
		Incident:    &e.investigationID,
		Source:      "triage",
		Note:        strings.TrimSpace(body.Question),
		CreatedBy:   "triage:" + e.investigationID.String(),
	}

	if body.Subject.Kind == "asset" || body.Subject.Kind == "change" {
		targetID, err := uuid.Parse(strings.TrimSpace(body.Subject.Value))
		if err != nil {
			return nil, errors.New("asset / change 的 value 须为本事件调查范围内的主机 UUID")
		}
		if _, err := e.investigationAsset(ctx, targetID); err != nil {
			return nil, err
		}
		if !slices.Contains(req.Assets, targetID) {
			req.Assets = append(req.Assets, targetID)
		}
		if body.Subject.Kind == "change" {
			if body.ChangeKey == "" {
				return nil, errors.New("change 须带 change_key：管理员批准的是一项具体变更，不是这台主机上的所有变更")
			}
			req.Subject = questions.ChangeSubject(targetID, body.ChangeKey)
		}
	}

	// 限制单个事件经研判自动新开的问题数量，避免刷屏待答列表（合并进已有 open 问题不受此限）。
	created, err := e.DB.Question.Query().Where(question.CreatedByEQ(req.CreatedBy), question.StatusEQ("open")).Count(ctx)
	if err != nil {
		return nil, err
	}
	if created >= maxTriageNewQuestions {
		if normSubject, nErr := questions.Normalize(req.Kind, req.SubjectKind, req.Subject); nErr == nil {
			exists, eErr := e.DB.Question.Query().Where(
				question.StatusEQ("open"),
				question.KindEQ(req.Kind),
				question.SubjectKindEQ(req.SubjectKind),
				question.SubjectEQ(normSubject),
			).Exist(ctx)
			if eErr != nil {
				return nil, eErr
			}
			if !exists {
				return nil, fmt.Errorf("当前事件已有 %d 个待答问题，暂不新开更多问题；请基于现有证据客观定性", maxTriageNewQuestions)
			}
		}
	}

	res, err := questions.Ask(ctx, e.DB, req, time.Now())
	var invalid questions.ErrInvalid
	if errors.As(err, &invalid) {
		return nil, invalid
	}
	if err != nil {
		return nil, err
	}

	normSubject, _ := questions.Normalize(req.Kind, req.SubjectKind, req.Subject)
	if res.Answered {
		basis := make([]map[string]any, 0, len(res.Facts))
		factRefs := make([]string, 0, len(res.Facts))
		for _, f := range res.Facts {
			ref := facts.Ref("F", f.ID)
			factRefs = append(factRefs, ref)
			m := map[string]any{"ref": ref, "kind": f.Kind, "content": f.Content}
			if f.Holder != "" {
				m["holder"] = f.Holder
			}
			if f.ExpiresAt != nil {
				m["expires_at"] = f.ExpiresAt
			}
			basis = append(basis, m)
		}
		recordRefs := make([]string, 0, len(res.Records))
		for _, r := range res.Records {
			recordRefs = append(recordRefs, r.Ref)
		}
		return map[string]any{
			"status":          "ok",
			"answered":        true,
			"question_status": "answered",
			"kind":            req.Kind,
			"subject_kind":    req.SubjectKind,
			"subject":         normSubject,
			"facts":           basis,
			"fact_refs":       factRefs,
			"records":         res.Records,
			"record_refs":     recordRefs,
			"context":         res.Context,
			"note":            "总控已给出权威依据；依据仅在写明的主机、时间与范围内成立，不外推到其他对象。",
		}, nil
	}

	qRef := questions.Ref(res.Question.ID)
	return map[string]any{
		"status":          "ok",
		"answered":        false,
		"question_status": "queued",
		"question_ref":    qRef,
		"question_id":     res.Question.ID.String(),
		"kind":            req.Kind,
		"subject_kind":    req.SubjectKind,
		"subject":         normSubject,
		"merged":          res.Merged,
		"asked_count":     res.Question.AskedCount,
		"context":         res.Context,
		"note":            "已进入自治总控待答问题队列；在管理员作答前请按现有证据客观定性（关键归属或授权缺口未解时保持 suspicious），管理员作答后平台会自动按新事实重审。",
	}, nil
}
