package enroll

import (
	"context"
	"database/sql"
	"errors"
	"math/rand/v2"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"openxdr/server/ent"
)

// serializableAttempts 批量装机时不同主机也会互相冲突（按主机名查要扫整张资产表），要留足重试
const serializableAttempts = 20

// Serializable 在可串行化事务里执行 fn，遇到序列化冲突就随机等一小会儿整个重来，fn 因此可能执行多次。
// 按主机名查不到就建资产的地方都要走可串行化事务（文档导入见 hostimport）：有一处不走，就挡不住同名并发建出两条
func Serializable(ctx context.Context, db *ent.Client, fn func(tx *ent.Tx) error) error {
	for attempt := 1; ; attempt++ {
		err := serializableOnce(ctx, db, fn)
		var pgErr *pgconn.PgError
		if err == nil || attempt >= serializableAttempts || !errors.As(err, &pgErr) || pgErr.Code != "40001" {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(rand.N(time.Duration(attempt) * 10 * time.Millisecond)):
		}
	}
}

func serializableOnce(ctx context.Context, db *ent.Client, fn func(tx *ent.Tx) error) error {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}
