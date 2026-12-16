package airuntime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/nats-io/nats.go"

	"openxdr/server/internal/natsretry"
)

// ErrNodeOffline 表示目标 Solaris 会话所在节点当前离线或未订阅跨节点路由，调用方应优雅降级至数据库快照。
var ErrNodeOffline = errors.New("目标 AI 会话所在节点当前不可达")

// NodeSessionRequest 跨节点 Solaris 会话操作请求（通过 NATS request/reply 投递到属主节点）。
type NodeSessionRequest struct {
	Op                string `json:"op"` // probe / inspect / artifact / followup / fork_seed
	SolarisSessionID  string `json:"solarisSessionId"`
	ConversationID    string `json:"conversationId,omitempty"`
	IncidentID        string `json:"incidentId,omitempty"`
	Prompt            string `json:"prompt,omitempty"`
	Actor             string `json:"actor,omitempty"`
	AllowManualLocked bool   `json:"allowManualLocked,omitempty"`
	ArtifactRef       string `json:"artifactRef,omitempty"`
	Offset            uint64 `json:"offset,omitempty"`
	Limit             int    `json:"limit,omitempty"`
}

// NodeSessionResponse 跨节点 Solaris 会话操作响应。
type NodeSessionResponse struct {
	OK    bool            `json:"ok"`
	Error string          `json:"error,omitempty"`
	Data  json.RawMessage `json:"data,omitempty"`
}

// NodeSessionHandler 节点本地处理跨节点会话路由请求的回调函数。
type NodeSessionHandler func(ctx context.Context, req NodeSessionRequest) (any, error)

// remoteHandleTimeout 属主节点处理一次跨节点会话请求的上限（含推理）。
const remoteHandleTimeout = 3 * time.Minute

// SessionNodeRouter 多节点 Solaris 会话 NATS request/reply 路由器。
// 单机模式（nc == nil）或目标节点即本节点时零网络开销直接本地执行。
type SessionNodeRouter struct {
	localNode string
	nc        *nats.Conn
	retry     natsretry.Policy

	mu      sync.RWMutex
	handler NodeSessionHandler
	sub     *nats.Subscription
}

// NewSessionNodeRouter 创建跨节点会话路由器；natsURL 为空时退化为纯本地执行模式。
func NewSessionNodeRouter(natsURL, nodeID string) (*SessionNodeRouter, error) {
	r := &SessionNodeRouter{
		localNode: strings.TrimSpace(nodeID),
		retry:     natsretry.Default,
	}
	if strings.TrimSpace(natsURL) == "" {
		return r, nil
	}
	nc, err := nats.Connect(
		natsURL,
		nats.Name("openxdr-ai-session-"+r.localNode),
		nats.MaxReconnects(-1),
		nats.ReconnectWait(time.Second),
	)
	if err != nil {
		return nil, err
	}
	r.nc = nc
	return r, nil
}

// RegisterHandler 注册本节点处理跨节点会话请求的回调，并开始订阅 openxdr.ai.node.<localNode>。
func (r *SessionNodeRouter) RegisterHandler(h NodeSessionHandler) error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.handler = h
	if r.nc == nil || r.localNode == "" || r.sub != nil {
		return nil
	}
	subject := "openxdr.ai.node." + r.localNode
	sub, err := r.nc.Subscribe(subject, func(msg *nats.Msg) {
		var req NodeSessionRequest
		if err := json.Unmarshal(msg.Data, &req); err != nil {
			raw, _ := json.Marshal(NodeSessionResponse{OK: false, Error: "请求解码失败: " + err.Error()})
			_ = msg.Respond(raw)
			return
		}
		r.mu.RLock()
		fn := r.handler
		r.mu.RUnlock()
		if fn == nil {
			raw, _ := json.Marshal(NodeSessionResponse{OK: false, Error: "节点尚未就绪"})
			_ = msg.Respond(raw)
			return
		}
		// 异步处理避免阻塞 NATS 订阅分派协程，给推理操作留足超时窗口。
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), remoteHandleTimeout)
			defer cancel()
			val, err := fn(ctx, req)
			var resp NodeSessionResponse
			if err != nil {
				resp = NodeSessionResponse{OK: false, Error: err.Error()}
			} else {
				encoded, mErr := json.Marshal(val)
				if mErr != nil {
					resp = NodeSessionResponse{OK: false, Error: mErr.Error()}
				} else {
					resp = NodeSessionResponse{OK: true, Data: encoded}
				}
			}
			raw, _ := json.Marshal(resp)
			_ = msg.Respond(raw)
		}()
	})
	if err != nil {
		return err
	}
	r.sub = sub
	_ = r.nc.FlushTimeout(5 * time.Second)
	return nil
}

// Call 将请求路由到 targetNode；若 targetNode 为空或即本节点则直接本地调用。
func (r *SessionNodeRouter) Call(ctx context.Context, targetNode string, req NodeSessionRequest, out any) error {
	if r == nil {
		return errors.New("会话路由器未初始化")
	}
	targetNode = strings.TrimSpace(targetNode)
	if targetNode == "" || targetNode == r.localNode {
		r.mu.RLock()
		fn := r.handler
		r.mu.RUnlock()
		if fn == nil {
			return errors.New("本地 AI 会话处理器未注册")
		}
		val, err := fn(ctx, req)
		if err != nil {
			return err
		}
		if out == nil {
			return nil
		}
		raw, err := json.Marshal(val)
		if err != nil {
			return err
		}
		return json.Unmarshal(raw, out)
	}

	if r.nc == nil {
		return fmt.Errorf("%w（未配置 NATS_URL，目标节点 %s）", ErrNodeOffline, targetNode)
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return err
	}
	subject := "openxdr.ai.node." + targetNode
	// 属主节点收下请求后宕机就永远等不到回复；调用方没给期限时按远端处理上限兜底
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, remoteHandleTimeout+15*time.Second)
		defer cancel()
	}
	var reply *nats.Msg
	err = r.retry.Do(ctx, func() error {
		var reqErr error
		reply, reqErr = r.nc.RequestWithContext(ctx, subject, payload)
		return reqErr
	}, func(e error) bool {
		return errors.Is(e, nats.ErrNoResponders)
	})
	if errors.Is(err, nats.ErrNoResponders) {
		return fmt.Errorf("%w（节点 %s）", ErrNodeOffline, targetNode)
	}
	if err != nil {
		return fmt.Errorf("跨节点 AI 会话请求失败（节点 %s）: %w", targetNode, err)
	}
	var resp NodeSessionResponse
	if err := json.Unmarshal(reply.Data, &resp); err != nil {
		return fmt.Errorf("解析远端节点响应失败: %w", err)
	}
	if !resp.OK {
		return errors.New(resp.Error)
	}
	if out != nil && len(resp.Data) > 0 {
		return json.Unmarshal(resp.Data, out)
	}
	return nil
}

// Close 关闭 NATS 订阅与连接。
func (r *SessionNodeRouter) Close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	if r.sub != nil {
		_ = r.sub.Unsubscribe()
		r.sub = nil
	}
	r.mu.Unlock()
	if r.nc != nil {
		r.nc.Close()
	}
}
