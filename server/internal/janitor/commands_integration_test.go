//go:build integration

package janitor

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/internal/commandgate"
	"openxdr/server/internal/response"
	"openxdr/server/internal/testdb"
	"openxdr/server/pb"
)

// 过了窗口仍没回执的指令记为结果未知；窗口内的和已有结果的不动；之后补交的回执照样落库
func TestSettleCommands(t *testing.T) {
	ctx, client := testdb.New(t)
	agent := uuid.New()
	host := client.Asset.Create().SetHostname("h").SetAgentID(agent).SaveX(ctx)
	now := time.Now()
	old, recent := now.Add(-commandgate.UnsettledWindow-time.Minute), now.Add(-commandgate.UnsettledWindow+time.Minute)
	ids := map[uuid.UUID]string{}
	var late uuid.UUID
	for _, c := range []struct {
		status string
		at     time.Time
		want   string
	}{
		{"pending", old, "unknown"}, {"sent", old, "unknown"}, {"pending", recent, "pending"}, {"sent", recent, "sent"},
		{"succeeded", old, "succeeded"}, {"failed", old, "failed"},
	} {
		cmd := client.Command.Create().SetKind("exec").SetAssetID(host.ID).SetCmd("true").SetStatus(c.status).SetCreatedAt(c.at).SaveX(ctx)
		ids[cmd.ID] = c.want
		if c.status == "sent" && c.want == "unknown" {
			late = cmd.ID
		}
	}
	// 外部执行器的任务有自己的超时，不归这里收口
	external := client.Command.Create().SetKind("unblock_address").SetAssetID(host.ID).SetExecutorID(uuid.New()).SetStatus("sent").SetCreatedAt(old).SaveX(ctx)
	ids[external.ID] = "sent"
	if n, err := (&Janitor{DB: client}).settleCommands(ctx, now); err != nil || n != 2 {
		t.Fatalf("应收口 2 条：n=%d err=%v", n, err)
	}
	for id, want := range ids {
		got := client.Command.GetX(ctx, id)
		if got.Status != want || want == "unknown" && (got.CompletedAt != nil || got.Detail == nil) {
			t.Errorf("应为 %s：%+v", want, got)
		}
	}
	res := &pb.CommandResult{CommandId: late.String(), Status: pb.CommandResult_SUCCEEDED, Detail: "退出码 0"}
	if err := response.NewHub(client, true).Complete(ctx, agent, res); err != nil {
		t.Fatal(err)
	}
	if got := client.Command.GetX(ctx, late); got.Status != "succeeded" || got.CompletedAt == nil {
		t.Fatalf("补交的回执应覆盖结果未知：%+v", got)
	}
}
