package liveness

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"openxdr/server/ent"
	"openxdr/server/ent/alert"
	"openxdr/server/ent/asset"
	"openxdr/server/internal/sigma"
)

// 被停止与失联：agent 收到停止信号时最后报一次健康快照，带上谁、用什么信号、何时停、当时的系统状态。
// 失联时快照里有这份告知，就不是断网或崩溃——单独停掉的出 4 级告警进关联与研判（研判看运维意图与维护窗口），
// 主机关机的照常记失联、不告警。只在判定失联时看：systemctl restart、升级、维护重启很快就回来，等不到失联。
// agent 回来后下一份快照不带告知，自然覆盖。

// stopFresh 停止告知要是这台主机最后的动静：之后指令通道还在刷心跳，说明停下的那个进程之后 agent 又起来过，
// 告知已经过时，按普通失联处理
const stopFresh = time.Minute

type stopInfo struct {
	AtUnixMs    int64  `json:"atUnixMs"`
	Signal      string `json:"signal"`
	SenderPid   uint32 `json:"senderPid"`
	SenderComm  string `json:"senderComm"`
	SystemState string `json:"systemState"`
	Shutdown    bool   `json:"shutdown"`
	// received 服务端收到这份停止告知的时刻。agent 自报的 atUnixMs 来自主机时钟，被调表后会把告警挪出关联窗口，
	// 告警时间与通知文案一律用服务端时刻
	received time.Time
}

// stoppingOf 资产最后一份健康快照里的停止告知；没有或已过时返回 nil
func stoppingOf(a *ent.Asset) *stopInfo {
	var h struct {
		ReceivedAt time.Time `json:"receivedAt"`
		Stopping   *stopInfo `json:"stopping"`
	}
	if json.Unmarshal(a.CollectorHealth, &h) != nil || h.Stopping == nil || a.LastSeen.Sub(h.ReceivedAt) > stopFresh {
		return nil
	}
	h.Stopping.received = h.ReceivedAt
	return h.Stopping
}

func (s *stopInfo) at() time.Time { return s.received }

// describe 给人看的一句话：何时、什么信号、谁发的、系统状态
func (s *stopInfo) describe() string {
	sender := "发送方未知"
	switch {
	case s.SenderPid != 0 && s.SenderComm != "":
		sender = fmt.Sprintf("发送方 %s（pid %d）", s.SenderComm, s.SenderPid)
	case s.SenderPid != 0:
		sender = fmt.Sprintf("发送方 pid %d", s.SenderPid)
	case s.SenderComm != "":
		sender = "发送方 " + s.SenderComm
	}
	state := s.SystemState
	if state == "" {
		state = "未知"
	}
	return fmt.Sprintf("%s 收到 %s，%s，系统状态 %s", formatDisplayTime(s.at(), "01-02 15:04:05 (UTC-07:00)"), s.Signal, sender, state)
}

// stopped 单独被停的 agent：先落告警（同一次停止只落一条，推送失败重试时不重复），再推送，最后落失联标记
func (w *Watcher) stopped(ctx context.Context, assets []*ent.Asset, now time.Time) error {
	if len(assets) == 0 {
		return nil
	}
	lines := make([]string, len(assets))
	for i, a := range assets {
		s := stoppingOf(a)
		if err := w.stopAlert(ctx, a, s, now); err != nil {
			return err
		}
		lines[i] = fmt.Sprintf("%s：%s，此后 %s 没有上报", a.Hostname, s.describe(), since(now, s.at()))
	}
	if err := w.Notify(ctx, fmt.Sprintf("%d 台主机 agent 被停止", len(assets)),
		strings.Join(lines, "\n")+"\n不是主机关机：agent 被单独停掉，采集与检测已中断，已出 4 级告警进入研判", "/assets"); err != nil {
		return err
	}
	if err := w.DB.Asset.Update().Where(asset.IDIn(ids(assets)...)).SetSilentSince(now).Exec(ctx); err != nil {
		return err
	}
	slog.Warn("agent 被停止", "count", len(assets))
	return nil
}

// stopAlert 告警时间取停止时刻，与同一时刻的 systemctl stop / taskkill 规则命中落在同一个关联窗口里；
// 同一次停止（停止时刻之后已有这条告警）不再落
func (w *Watcher) stopAlert(ctx context.Context, a *ent.Asset, s *stopInfo, now time.Time) error {
	at := s.at()
	exists, err := w.DB.Alert.Query().Where(alert.RuleIDEQ(sigma.RuleAgentStopped), alert.AssetIDEQ(a.ID), alert.TsGTE(at)).Exist(ctx)
	if err != nil || exists {
		return err
	}
	detail := fmt.Sprintf("主机 %s 的 agent 被停止后 %s 没有恢复上报：%s。停止前 agent 判定不是主机关机或重启。"+
		"拿下主机后先停 agent 是常见动作；发送方是 systemd（pid 1）时多为 systemctl stop/kill 或 unit 被改。"+
		"核对同一时间段有无运维意图、维护窗口或平台指令，以及同主机上停用、卸载 agent 的命令告警",
		a.Hostname, since(now, at), s.describe())
	return w.DB.Alert.Create().SetTs(at).SetLastTs(at).SetRuleID(sigma.RuleAgentStopped).SetSeverity(4).
		SetAssetID(a.ID).SetDetail(detail).Exec(ctx)
}
