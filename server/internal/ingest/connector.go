package ingest

import (
	"encoding/hex"
	"time"

	"github.com/google/uuid"

	"openxdr/server/internal/connector"
)

// ConnectorEventID 同一集成逐字重发同一事件得到同一个 ID；时间参与计算，保证同一 ID 必是同一 ts（分区表主键前提）
func ConnectorEventID(integration uuid.UUID, e connector.Event) uuid.UUID {
	return StableID("connector", integration.String(), e.UID, e.Time.UTC().Format(time.RFC3339Nano), hex.EncodeToString(e.Digest[:]))
}
