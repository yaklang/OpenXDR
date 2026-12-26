package ingest

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"

	"openxdr/server/internal/av"
	"openxdr/server/internal/intel"
)

// AVEnvelope 把一条扫描结论封装为稳定信封。来源组与观察者只取自集成配置；
// 资产线索留在 raw 里，消费事务内再按组内资产核对归属。
func AVEnvelope(origin av.Origin, event av.Event) Envelope {
	file := map[string]any{}
	if event.File.Path != "" {
		file["path"] = event.File.Path
	}
	if event.File.SHA256 != "" {
		file["sha256"] = event.File.SHA256
	}
	if event.File.SHA1 != "" {
		file["sha1"] = event.File.SHA1
	}
	if event.File.MD5 != "" {
		file["md5"] = event.File.MD5
	}
	if event.File.TLSH != "" {
		file["tlsh"] = event.File.TLSH
	}
	if event.File.Size > 0 {
		file["size"] = event.File.Size
	}
	avDoc := map[string]any{
		"engine":    event.Engine,
		"verdict":   event.Verdict(),
		"signature": event.Signature,
	}
	if event.Scanner != "" {
		avDoc["scanner"] = event.Scanner
	}
	if event.Detail != "" {
		avDoc["detail"] = event.Detail
	}
	assetDoc := map[string]any{}
	if event.Asset.Hostname != "" {
		assetDoc["hostname"] = event.Asset.Hostname
	}
	if event.Asset.IP != "" {
		assetDoc["ip"] = event.Asset.IP
	}
	raw, _ := json.Marshal(map[string]any{
		"metadata": map[string]any{
			"product":           map[string]any{"name": "AV"},
			"observer":          origin.Observer,
			"group_id":          origin.GroupID,
			"correlation_scope": origin.GroupID.String() + "|" + origin.Observer + "|" + event.AssetKey(),
			"av_engine":         event.Engine,
			"av_verdict":        event.Verdict(),
			"av_signature":      event.Signature,
		},
		"file":      file,
		"av":        avDoc,
		"asset":     assetDoc,
		"timestamp": event.Time.UTC().Format("2006-01-02T15:04:05.999999999Z07:00"),
	})
	return Envelope{
		Version: EnvelopeVersion,
		// 事件表主键是 (id, ts)：调用方复用 eventId 却换了时间的是另一条事件，ID 也要不同
		ID:           StableID("av", origin.GroupID.String(), origin.Observer, event.CanonicalID(), event.Time.UTC().Format(time.RFC3339Nano)),
		PartitionKey: "av|" + origin.GroupID.String() + "|" + origin.Observer + "|" + event.AssetKey(),
		Timestamp:    event.Time,
		ClassUID:     2004,
		Source:       "av",
		Raw:          raw,
		AV:           &origin,
		// 消费侧按规范化原文反解，不信任信封里额外拼出的字段
		AVEvent: event.Raw,
		// 判定要进指纹：可疑升级成恶意是新的结论，不能并进先前的可疑告警；同一样本落在两个路径要各自处置。
		// 路径最长 4096 字节，直接拼进去会超过去重表主键的索引上限，取摘要
		FingerprintSuffix: "|av|" + origin.Observer + "|" + event.Engine + "|" + event.Verdict() + "|" + event.Signature +
			"|" + StableID(event.File.SHA256, event.File.Path).String(),
	}
}

// avHit 在消费事务内重新核对组内资产归属，并产出告警命中。
// clean 结论只落事件不出告警，也不跑规则/情报检测（避免原文里的资产线索或哈希被当成命中来源重复告警）；
// 归属匹配不到或多台都不猜，保持未归属。
func avHit(ctx context.Context, tx *sql.Tx, e Envelope) (envelopes []Envelope, external *intel.Hit, skipDetection bool, err error) {
	if e.Source != "av" {
		return []Envelope{e}, nil, false, nil
	}
	event, err := av.Parse(e.AVEvent)
	if err != nil {
		return nil, nil, false, err
	}
	if !event.Time.Equal(e.Timestamp) || e.ClassUID != 2004 {
		return nil, nil, false, fmt.Errorf("AV 信封与原始证据不一致")
	}
	e.AssetID, e.AssetOS = nil, ""
	id, os, err := avAsset(ctx, tx, e.AV.GroupID, event.Asset)
	if err != nil {
		return nil, nil, false, err
	}
	if id != nil {
		e.AssetID, e.AssetOS, e.PartitionKey = id, os, id.String()
	}
	if event.Clean() {
		return []Envelope{e}, nil, true, nil
	}
	hit := &intel.Hit{
		RuleID:   event.RuleID(),
		Severity: event.Severity(),
		Detail:   fmt.Sprintf("%s %s（%s，%s）", event.Verdict(), event.Signature, event.Engine, event.File.Path),
	}
	return []Envelope{e}, hit, false, nil
}

// avAsset 在组内按主机名优先、IP 其次查找恰好一台未退役的资产；重复或缺失都不归属。
func avAsset(ctx context.Context, tx *sql.Tx, group uuid.UUID, clue av.Asset) (*uuid.UUID, string, error) {
	if clue.Hostname != "" {
		id, os, n, err := lookupAsset(ctx, tx, group, "hostname = $2", clue.Hostname)
		if err != nil {
			return nil, "", err
		}
		if n == 1 {
			return id, os, nil
		}
		if n > 1 {
			return nil, "", nil
		}
	}
	if clue.IP != "" {
		id, os, n, err := lookupAsset(ctx, tx, group, "ip_addrs ? $2", clue.IP)
		if err != nil {
			return nil, "", err
		}
		if n == 1 {
			return id, os, nil
		}
	}
	return nil, "", nil
}

func lookupAsset(ctx context.Context, tx *sql.Tx, group uuid.UUID, clause, value string) (*uuid.UUID, string, int, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, COALESCE(os,'') FROM assets
WHERE group_id=$1 AND `+clause+` AND retired_at IS NULL
FOR SHARE`, group, value)
	if err != nil {
		return nil, "", 0, err
	}
	defer rows.Close()
	var id uuid.UUID
	var os string
	count := 0
	for rows.Next() {
		if err := rows.Scan(&id, &os); err != nil {
			return nil, "", 0, err
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return nil, "", 0, err
	}
	if count != 1 {
		return nil, "", count, nil
	}
	return &id, os, 1, nil
}
