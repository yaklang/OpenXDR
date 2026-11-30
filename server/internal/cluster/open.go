package cluster

import (
	"database/sql"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

// OpenDB 打开只连可写主库的连接池：建连时查一次 transaction_read_only，只读的当场拒绝，由调用方重试。
//
// 切主时代理要过几秒才摘掉旧主，这几秒里新建的连接会落到刚变成备库的节点上：写入一直报只读，直到连接寿命到期
// （2026-11-30 持续了 30 分钟）；advisory lock 只在单个实例里互斥，在备库上照样拿得到，独占的租约连接又不受
// 连接寿命限制，两个节点会同时以为自己是单活任务的执行者。
// 主库降级要重启 PostgreSQL，已有连接随之断开，所以只需把住建连这一关；网络隔离的旧主由 HAProxy 断开会话。
func OpenDB(dsn string) (*sql.DB, error) {
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	cfg.ValidateConnect = pgconn.ValidateConnectTargetSessionAttrsReadWrite
	return stdlib.OpenDB(*cfg), nil
}
