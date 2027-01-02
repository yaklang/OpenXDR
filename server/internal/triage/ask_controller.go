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
)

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
	if body.Subject.Kind == "rule" || body.Subject.Kind == "fact" || body.Subject.Kind == "renewal" {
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
