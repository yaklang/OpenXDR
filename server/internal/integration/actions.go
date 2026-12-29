package integration

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"

	"openxdr/server/internal/containment"
)

// ActionBroker 外部执行器的任务队列（containment.Engine）
type ActionBroker interface {
	ClaimActions(ctx context.Context, integration, group uuid.UUID, wait time.Duration) ([]containment.SignedAction, error)
	RecordReceipt(ctx context.Context, integration, group, id uuid.UUID, r containment.Receipt) error
}

// maxClaimWait 长轮询最多等这么久，留在鉴权中间件的 15 秒之内
const maxClaimWait = 10

// actionBody 读请求体。未知字段忽略，方便对方先升级
func actionBody(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	if dec.Decode(v) != nil || dec.Decode(new(any)) != io.EOF {
		Error(w, 400, "invalid_argument", "the request body is not valid JSON")
		return false
	}
	return true
}

func actionGroup(w http.ResponseWriter, r *http.Request) (principal, bool) {
	p := r.Context().Value(principalKey{}).(principal)
	if ActionsConflict(p.Integration.Scopes) || ActionsConflict(p.Token.Scopes) {
		Error(w, 403, "forbidden", "actions:execute cannot be combined with write scopes or incidents:resolve")
		return p, false
	}
	if len(p.Groups) != 1 {
		Error(w, 403, "forbidden", "executing actions requires exactly one authorized group")
		return p, false
	}
	return p, true
}

// claimActions 执行器来取任务，没有就最多等 wait 秒
func (s *Service) claimActions(w http.ResponseWriter, r *http.Request) {
	p, ok := actionGroup(w, r)
	if !ok {
		return
	}
	var body struct {
		Wait int `json:"wait"`
	}
	if !actionBody(w, r, &body) {
		return
	}
	if body.Wait < 0 || body.Wait > maxClaimWait {
		Error(w, 400, "invalid_argument", "wait must be between 0 and 10 seconds")
		return
	}
	if s.Actions == nil {
		actionError(w, containment.ErrExecutorOff)
		return
	}
	actions, err := s.Actions.ClaimActions(r.Context(), p.Integration.ID, p.Groups[0], time.Duration(body.Wait)*time.Second)
	if err != nil {
		actionError(w, err)
		return
	}
	if len(actions) > 0 {
		RecordActivity(r.Context(), s.DB, p.Integration.ID, "actions", len(actions))
	}
	JSON(w, 200, map[string]any{"actions": actions})
}

// actionReceipt 执行器回报结果
func (s *Service) actionReceipt(w http.ResponseWriter, r *http.Request) {
	p, ok := actionGroup(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		Error(w, 404, "not_found", "no such action")
		return
	}
	var body containment.Receipt
	if !actionBody(w, r, &body) {
		return
	}
	if s.Actions == nil {
		actionError(w, containment.ErrExecutorOff)
		return
	}
	if err := s.Actions.RecordReceipt(r.Context(), p.Integration.ID, p.Groups[0], id, body); err != nil {
		actionError(w, err)
		return
	}
	JSON(w, 200, map[string]any{"status": "recorded"})
}

func actionError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, containment.ErrExecutorOff):
		Error(w, 503, "not_enabled", "the executor is not enabled")
	case errors.Is(err, containment.ErrActionNotFound):
		Error(w, 404, "not_found", "no such action")
	case errors.Is(err, containment.ErrReceiptConflict):
		Error(w, 409, "conflict", "the action already has a different result or was never claimed")
	case errors.Is(err, containment.ErrReceiptInvalid):
		Error(w, 400, "invalid_argument", "the receipt is invalid: check outcome, code and detail (at most 500 characters)")
	default:
		slog.Warn("外部执行器任务处理失败", "err", err)
		Error(w, 503, "unavailable", "actions are temporarily unavailable")
	}
}
