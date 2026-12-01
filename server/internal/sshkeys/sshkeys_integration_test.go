//go:build integration

package sshkeys

import (
	"context"
	"testing"
	"time"

	"openxdr/server/ent"
	"openxdr/server/ent/alert"
	"openxdr/server/internal/sigma"
	"openxdr/server/internal/testdb"
	"openxdr/server/pb"
)

// 观测提交后上报 RPC 被取消：剩下的新钥匙仍要告警，否则下一份相同快照走快路径永远补不上
func TestNewKeyAlertsSurviveRPCCancel(t *testing.T) {
	ctx, client := testdb.New(t)
	g := client.Group.Create().SetName("ops").SaveX(ctx)
	host := client.Asset.Create().SetHostname("linux-cancel").SetGroupID(g.ID).SaveX(ctx)
	svc := &Service{DB: client}
	req := func(fps ...string) *pb.ReportSSHKeysRequest {
		r := &pb.ReportSSHKeysRequest{ObservedAtMs: time.Now().UnixMilli()}
		for _, fp := range fps {
			r.Keys = append(r.Keys, &pb.SSHAuthorizedKey{Account: "root", Path: "/root/.ssh/authorized_keys", KeyType: "ssh-ed25519", Fingerprint: fp})
		}
		return r
	}
	const fp1 = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
	const fp2 = "SHA256:SQfC+vTbLURn9cTkVxIS8fGQ3FKNAJWeB0o139+gV4M"
	const fp3 = "SHA256:NcQW5HBTfu9BcEAE6Fv50H5od9G7TfPoVJ1Cnb/jqLQ"
	if err := svc.IngestSnapshot(ctx, host.ID, req(fp1)); err != nil {
		t.Fatal(err)
	}
	rpc, cancel := context.WithCancel(ctx)
	defer cancel()
	// 第一条告警落库前 RPC 断开
	client.Alert.Use(func(next ent.Mutator) ent.Mutator {
		return ent.MutateFunc(func(c context.Context, m ent.Mutation) (ent.Value, error) {
			cancel()
			return next.Mutate(c, m)
		})
	})
	if err := svc.IngestSnapshot(rpc, host.ID, req(fp1, fp2, fp3)); err != nil {
		t.Fatal(err)
	}
	if n := client.Alert.Query().Where(alert.RuleIDEQ(sigma.RuleNewSSHKey)).CountX(ctx); n != 2 {
		t.Fatalf("两把新钥匙都应告警: %d", n)
	}
}
