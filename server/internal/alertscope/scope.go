// Package alertscope 告警归哪个组的唯一口径：有资产的跟着资产当前的组走，没有资产的用告警自带的 group_id
// （连接器告警入库时按接入凭据写入），两样都没有才算未归属，只有全局管理员可见。
// 控制台、集成接口、外发、研判与会话都从这里取；组级只读视图是同一口径的 SQL 写法（internal/queryrole）。
package alertscope

import (
	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/alert"
	"openxdr/server/ent/asset"
	"openxdr/server/ent/incident"
	"openxdr/server/ent/predicate"
)

// Group 告警归属的组，未归属为 nil。查询时须带 WithAsset
func Group(a *ent.Alert) *uuid.UUID {
	if a.AssetID == nil {
		return a.GroupID
	}
	if a.Edges.Asset == nil {
		return nil
	}
	return a.Edges.Asset.GroupID
}

// In 归属在 groups 之内的告警。group_id 为空时条件须是假而不是 NULL，取反后才会算作组外
func In(groups ...uuid.UUID) predicate.Alert {
	return alert.Or(
		alert.HasAssetWith(asset.GroupIDIn(groups...)),
		alert.And(alert.AssetIDIsNil(), alert.GroupIDNotNil(), alert.GroupIDIn(groups...)),
	)
}

// Incident 全部告警都归属在 groups 之内的 incident：关联可能跨组，有一条在组外就整个不可见
func Incident(groups ...uuid.UUID) predicate.Incident {
	return incident.And(incident.HasAlerts(), incident.Not(incident.HasAlertsWith(alert.Not(In(groups...)))))
}
