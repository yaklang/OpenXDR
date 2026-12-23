package ingest

import (
	"cmp"
	"encoding/hex"
	"time"

	"github.com/google/uuid"

	"openxdr/server/internal/connector"
)

// ConnectorEventID 同一集成逐字重发同一事件得到同一个 ID；时间参与计算，保证同一 ID 必是同一 ts（分区表主键前提）
func ConnectorEventID(integration uuid.UUID, e connector.Event) uuid.UUID {
	return StableID("connector", integration.String(), e.UID, e.Time.UTC().Format(time.RFC3339Nano), hex.EncodeToString(e.Digest[:]))
}

// ConnectorEnvelope 按发起端分片，资产归属留给消费事务。
func ConnectorEnvelope(origin connector.Origin, event connector.Event) Envelope {
	id := ConnectorEventID(origin.IntegrationID, event)
	key := cmp.Or(event.SrcIP, event.Device.UID, event.Device.IP, event.Device.Hostname, id.String())
	return Envelope{Version: EnvelopeVersion, ID: id, Source: connector.Source, Connector: &origin,
		Timestamp: event.Time, ClassUID: event.ClassUID, ConnTuple: event.ConnTuple, Raw: event.Fields,
		PartitionKey: connector.Source + "|" + origin.IntegrationID.String() + "|" + key}
}
