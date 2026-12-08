package airuntime

import (
	"context"
	"errors"
	"fmt"

	solarisagent "github.com/LordCasser/solaris-agent/go"
)

// ErrWrongNode 交互式会话归属于另一节点（多节点非粘滞路由触发 Fail-Closed 保护，绝不静默覆写）。
var ErrWrongNode = errors.New("会话归属于其他节点，当前节点拒绝写入")

// SessionAccessor 隔离会话存储访问实现。
// 当前版本由 LocalSessionAccessor 直接读写本机 SOLARIS_DATA_DIR；
// 未来需要多节点 HA 跨节点接管交互式长会话时，可替换为 ClusterSessionAccessor 而不改动上层业务。
type SessionAccessor interface {
	NodeID() string
	CheckNodeOwnership(ownerNodeID string) error
	CreateSession(ctx context.Context, opts solarisagent.CreateSessionOptions) (*solarisagent.Session, error)
	OpenSession(ctx context.Context, sessionID string, opts solarisagent.OpenSessionOptions) (*solarisagent.Session, error)
	ForkSession(ctx context.Context, sourceSessionID string, opts solarisagent.ForkSessionOptions) (*solarisagent.Session, error)
	DeleteSession(ctx context.Context, sessionID string) error
	InspectSession(ctx context.Context, sessionID string) (*solarisagent.SessionInspector, error)
	ListSessionSummaries(ctx context.Context) ([]solarisagent.SessionSummary, error)
}

// LocalSessionAccessor 单机优先的本地会话访问器，基于 Solaris LockScopeVolume。
type LocalSessionAccessor struct {
	rt     *Runtime
	nodeID string
}

var _ SessionAccessor = (*LocalSessionAccessor)(nil)

// NodeID 返回当前服务节点标识。
func (a *LocalSessionAccessor) NodeID() string {
	return a.nodeID
}

// CheckNodeOwnership 校验会话归属节点；非空且与本节点不一致时返回 ErrWrongNode。
func (a *LocalSessionAccessor) CheckNodeOwnership(ownerNodeID string) error {
	if ownerNodeID == "" || a.nodeID == "" || ownerNodeID == a.nodeID {
		return nil
	}
	return fmt.Errorf("%w（归属节点：%s，当前节点：%s）", ErrWrongNode, ownerNodeID, a.nodeID)
}

// CreateSession 在本地持久化卷创建新会话（会先同步最新 aiconf 配置）。
func (a *LocalSessionAccessor) CreateSession(ctx context.Context, opts solarisagent.CreateSessionOptions) (*solarisagent.Session, error) {
	srv, _, err := a.rt.ensureServer(ctx, nil)
	if err != nil {
		return nil, err
	}
	return srv.CreateSession(ctx, opts)
}

// OpenSession 打开本地已有持久化会话。
func (a *LocalSessionAccessor) OpenSession(ctx context.Context, sessionID string, opts solarisagent.OpenSessionOptions) (*solarisagent.Session, error) {
	srv, _, err := a.rt.ensureServer(ctx, nil)
	if err != nil {
		return nil, err
	}
	return srv.OpenSession(ctx, sessionID, opts)
}

// ForkSession 从静默会话或历史安全点分叉独立副本。
func (a *LocalSessionAccessor) ForkSession(ctx context.Context, sourceSessionID string, opts solarisagent.ForkSessionOptions) (*solarisagent.Session, error) {
	srv, _, err := a.rt.ensureServer(ctx, nil)
	if err != nil {
		return nil, err
	}
	return srv.ForkSession(ctx, sourceSessionID, opts)
}

// DeleteSession 删除静默会话在磁盘上的持久化数据；若运行时尚未冷启动则按需拉起，绝不静默跳过删除。
func (a *LocalSessionAccessor) DeleteSession(ctx context.Context, sessionID string) error {
	srv, _, err := a.rt.ensureServer(ctx, nil)
	if err != nil {
		return err
	}
	return srv.DeleteSession(ctx, sessionID)
}

// InspectSession 无锁只读检查本地会话状态与消息/用量投影。
func (a *LocalSessionAccessor) InspectSession(ctx context.Context, sessionID string) (*solarisagent.SessionInspector, error) {
	srv, _, err := a.rt.ensureServer(ctx, nil)
	if err != nil {
		return nil, err
	}
	return srv.InspectSession(ctx, sessionID)
}

// ListSessionSummaries 枚举本地持久化卷上的全部会话摘要（无锁容错）。
func (a *LocalSessionAccessor) ListSessionSummaries(ctx context.Context) ([]solarisagent.SessionSummary, error) {
	srv, _, err := a.rt.ensureServer(ctx, nil)
	if err != nil {
		return nil, err
	}
	return srv.ListSessionSummaries(ctx)
}
