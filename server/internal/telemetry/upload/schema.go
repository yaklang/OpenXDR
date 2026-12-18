package upload

import (
	"context"
	"database/sql"
	"fmt"
)

// EnsureSchema 建 telemetry_uploads 表（上传历史）。启动时执行，幂等。
// 表结构见 documentation/07-platform/telemetry.md §7；ent 迁移不碰此表。
func EnsureSchema(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return fmt.Errorf("telemetry: 数据库连接为空")
	}
	const ddl = `
CREATE TABLE IF NOT EXISTS telemetry_uploads (
  batch_id uuid PRIMARY KEY,
  window_from date NOT NULL,
  window_to date NOT NULL,
  tiers text[] NOT NULL,
  payload_sha256 text NOT NULL,
  bytes bigint NOT NULL,
  status text NOT NULL,
  http_status int NOT NULL DEFAULT 0,
  error text NOT NULL DEFAULT '',
  sent_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS telemetry_uploads_sent_at ON telemetry_uploads(sent_at);
`
	if _, err := db.ExecContext(ctx, ddl); err != nil {
		return fmt.Errorf("telemetry: 建 telemetry_uploads 表失败: %w", err)
	}
	return nil
}
