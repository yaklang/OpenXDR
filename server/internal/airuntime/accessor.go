package airuntime

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	solarisagent "github.com/LordCasser/solaris-agent/go/v2"
)

// ErrWrongNode 交互式会话归属于另一节点（多节点非粘滞路由触发 Fail-Closed 保护，绝不静默覆写）。
var ErrWrongNode = errors.New("会话归属于其他节点，当前节点拒绝写入")

// IsUnsupportedSessionSchemaError 判断错误是否为 Solaris 会话存储版本不兼容（如升级 v2 后的旧 Schema v7 目录）。
// 同时兼容本地 *solarisagent.ServiceError 与跨节点 NATS 路由序列化后的错误文本。
func IsUnsupportedSessionSchemaError(err error) bool {
	if err == nil {
		return false
	}
	return solarisagent.IsErrorCode(err, "session-schema-unsupported") ||
		strings.Contains(err.Error(), "session-schema-unsupported")
}

// IsSessionUnavailableError 判断历史会话因旧版 Schema 不兼容或目录缺失而无法打开/分叉，
// 便于只读追问与分叉探索安全降级为数据库最新快照。
func IsSessionUnavailableError(err error) bool {
	if err == nil {
		return false
	}
	return IsUnsupportedSessionSchemaError(err) ||
		solarisagent.IsErrorCode(err, "session-not-found") ||
		strings.Contains(err.Error(), "session-not-found")
}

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
	ReleaseSession(ctx context.Context, sess *solarisagent.Session) error
	InspectSession(ctx context.Context, sessionID string) (*solarisagent.SessionInspector, error)
	ListSessionSummaries(ctx context.Context) ([]solarisagent.SessionSummary, error)
}

// LocalSessionAccessor 单机优先的本地会话访问器，基于 Solaris LockScopeVolume。
//
// Solaris 对已打开的会话再次 OpenSession 返回同一底层句柄，Close 不计引用；
// 因此经本访问器拿到的会话必须用 ReleaseSession 归还，最后一个持有者归还时才真正关闭，
// 避免只读追问关掉正在运行的研判或对话。
type LocalSessionAccessor struct {
	rt     *Runtime
	nodeID string

	refMu sync.Mutex
	refs  map[string]int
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
	return a.hold(srv.CreateSession(ctx, opts))
}

// OpenSession 打开本地已有持久化会话。
func (a *LocalSessionAccessor) OpenSession(ctx context.Context, sessionID string, opts solarisagent.OpenSessionOptions) (*solarisagent.Session, error) {
	srv, _, err := a.rt.ensureServer(ctx, nil)
	if err != nil {
		return nil, err
	}
	return a.hold(srv.OpenSession(ctx, sessionID, opts))
}

// ForkSession 从静默会话或历史安全点分叉独立副本。
func (a *LocalSessionAccessor) ForkSession(ctx context.Context, sourceSessionID string, opts solarisagent.ForkSessionOptions) (*solarisagent.Session, error) {
	srv, _, err := a.rt.ensureServer(ctx, nil)
	if err != nil {
		return nil, err
	}
	return a.hold(srv.ForkSession(ctx, sourceSessionID, opts))
}

// hold 为成功拿到的会话句柄记一次引用。
func (a *LocalSessionAccessor) hold(sess *solarisagent.Session, err error) (*solarisagent.Session, error) {
	if err != nil {
		return nil, err
	}
	a.refMu.Lock()
	if a.refs == nil {
		a.refs = map[string]int{}
	}
	a.refs[sess.SessionID()]++
	a.refMu.Unlock()
	return sess, nil
}

// ReleaseSession 归还一次引用；最后一个持有者归还时关闭底层会话。
func (a *LocalSessionAccessor) ReleaseSession(ctx context.Context, sess *solarisagent.Session) error {
	if sess == nil {
		return nil
	}
	sid := sess.SessionID()
	a.refMu.Lock()
	a.refs[sid]--
	last := a.refs[sid] <= 0
	if last {
		delete(a.refs, sid)
	}
	a.refMu.Unlock()
	if !last {
		return nil
	}
	return sess.Close(ctx)
}

// DeleteSession 删除静默会话在磁盘上的持久化数据；若运行时尚未冷启动则按需拉起，绝不静默跳过删除。
// 对升级前遗留的旧版 Schema（如 v7）或损坏会话目录安全清理，避免重建同名会话卡死在 session-already-exists。
func (a *LocalSessionAccessor) DeleteSession(ctx context.Context, sessionID string) error {
	srv, _, err := a.rt.ensureServer(ctx, nil)
	if err != nil {
		return err
	}
	return a.rt.deleteSessionOrPurgeUnopenable(ctx, srv, sessionID)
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
