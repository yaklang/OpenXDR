package containment

import (
	"context"
	"time"

	"openxdr/server/ent"
	"openxdr/server/ent/fact"
	"openxdr/server/internal/facts"
)

// managedChannel 封锁目标落在已登记的管理通道（channel 事实：VPN 出口、跳板、运维代理）里就返回事实编号。
// 这类地址一封，所有人的运维连接一起断，现场只能按电源键恢复；通道上出现的可疑行为照样告警、照样结束进程，
// 只是不封这个地址。全局事实与资产所在组的事实都算
func managedChannel(ctx context.Context, db *ent.Client, host *ent.Asset, ip string) (string, error) {
	q := db.Fact.Query().Where(facts.Live(time.Now()), fact.KindEQ("channel"))
	if host.GroupID != nil {
		q.Where(fact.Or(fact.GroupIDIsNil(), fact.GroupIDEQ(*host.GroupID)))
	} else {
		q.Where(fact.GroupIDIsNil())
	}
	rows, err := q.All(ctx)
	if err != nil {
		return "", err
	}
	for _, f := range rows {
		if facts.Covers(f.Subject, ip) {
			return facts.Ref("F", f.ID), nil
		}
	}
	return "", nil
}
