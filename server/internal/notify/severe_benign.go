package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"openxdr/server/ent"
	"openxdr/server/ent/incident"
	"openxdr/server/ent/setting"
	"openxdr/server/internal/review"
)

// severeBenignKey 上次推高危良性汇总的时刻，存库：部署频繁，进程内计时每次重启都会清零
const severeBenignKey = "notify-severe-benign"

// severeBenignEvery 高危良性待确认按天汇总：AI 已判良性，不必即时打扰，但要有人确认
const severeBenignEvery = 24 * time.Hour

// severeBenignDigest 待人工处理的事件每 24 小时合并推送一次。
func (n *Notifier) severeBenignDigest(ctx context.Context, now time.Time) error {
	t, err := n.Settings.Current(ctx)
	if err != nil {
		return err
	}
	if t.URL == "" {
		return nil
	}
	var last time.Time
	if row, err := n.DB.Setting.Get(ctx, severeBenignKey); err == nil {
		_ = json.Unmarshal(row.Value, &last)
	} else if !ent.IsNotFound(err) {
		return err
	}
	if now.Sub(last) < severeBenignEvery {
		return nil
	}
	rows, err := n.DB.Incident.Query().Where(review.SevereBenign()).Order(ent.Asc(incident.FieldCreatedAt)).All(ctx)
	if err != nil {
		return err
	}
	// 结案审计确定结不掉、已转人工的事件一起汇总：这类事件创建时 AI 还在跟进，没有逐条推过
	handed, err := n.DB.Incident.Query().Where(review.HandedOff(), incident.Not(review.SevereBenign())).Order(ent.Asc(incident.FieldCreatedAt)).All(ctx)
	if err != nil {
		return err
	}
	overdue, err := n.DB.Incident.Query().Where(review.OverdueThreat(now), incident.Not(review.HandedOff()), incident.Not(review.DecoyOnly())).Order(ent.Asc(incident.FieldCreatedAt)).All(ctx)
	if err != nil || len(rows)+len(handed)+len(overdue) == 0 {
		return err
	}
	body := severeBenignBody(rows, t.LinkBase) + handedOffBody(handed, t.LinkBase) + overdueBody(overdue, t.LinkBase)
	title := "高危良性待确认"
	if len(overdue) > 0 {
		title = "待人工复核事件汇总"
	} else if len(rows) == 0 {
		title = "AI 无法自动结案的事件"
	}
	if err := send(ctx, n.Client, t.URL, t.Format, payload(t.Format, Text{Title: title, Body: body}, body)); err != nil {
		n.Settings.Record(ctx, err)
		return err
	}
	n.Settings.Record(ctx, nil)
	value, _ := json.Marshal(now)
	c, err := n.DB.Setting.Update().Where(setting.IDEQ(severeBenignKey)).SetValue(value).Save(ctx)
	if err == nil && c == 0 {
		err = n.DB.Setting.Create().SetID(severeBenignKey).SetValue(value).Exec(ctx)
	}
	slog.Info("待人工复核汇总已推送", "incidents", len(rows), "handed_off", len(handed), "overdue", len(overdue))
	return err
}

// severeBenignBody 每个事件一行，最多 20 行
func severeBenignBody(rows []*ent.Incident, linkBase string) string {
	return digestList(rows, linkBase, "高危良性待确认", "AI 判为良性，但告警是高危或严重级、主机上没有写明业务的资产角色或授权事实，需要人确认后结案（给主机补上事实，同类事件以后可由审计员自动结案）。")
}

func overdueBody(rows []*ent.Incident, linkBase string) string {
	return digestList(rows, linkBase, "已转人工的可疑或恶意事件", "以下事件自创建已超过 3 天，仍未结案。")
}

func digestList(rows []*ent.Incident, linkBase, title, description string) string {
	if len(rows) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "📋【OpenXDR】%s：%d 个事件\n%s\n", title, len(rows), description)
	for i, inc := range rows {
		if i == 20 {
			fmt.Fprintf(&b, "…另有 %d 个\n", len(rows)-20)
			break
		}
		title := inc.ID.String()
		if inc.Title != nil {
			title = *inc.Title
		}
		fmt.Fprintf(&b, "· %s", title)
		if linkBase != "" {
			fmt.Fprintf(&b, "｜%s/incidents/%s", linkBase, inc.ID)
		}
		b.WriteString("\n")
	}
	if linkBase != "" {
		fmt.Fprintf(&b, "🔗 待复核列表：%s/incidents?status=review\n", linkBase)
	}
	return b.String()
}

// handedOffBody 结案审计结不掉的事件：每行带上结不掉的原因，最多 20 行
func handedOffBody(rows []*ent.Incident, linkBase string) string {
	if len(rows) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "📋【OpenXDR】AI 无法自动结案：%d 个事件\nAI 已研判，但结案审计因下列原因结不掉，已转人工复核。\n", len(rows))
	for i, inc := range rows {
		if i == 20 {
			fmt.Fprintf(&b, "…另有 %d 个\n", len(rows)-20)
			break
		}
		title := inc.ID.String()
		if inc.Title != nil {
			title = *inc.Title
		}
		fmt.Fprintf(&b, "· %s", title)
		if inc.Work != nil {
			fmt.Fprintf(&b, "：%s", strings.TrimPrefix(inc.Work.Reason, review.HandoffPrefix))
		}
		if linkBase != "" {
			fmt.Fprintf(&b, "｜%s/incidents/%s", linkBase, inc.ID)
		}
		b.WriteString("\n")
	}
	if linkBase != "" {
		fmt.Fprintf(&b, "🔗 待复核列表：%s/incidents?status=review\n", linkBase)
	}
	return b.String()
}
