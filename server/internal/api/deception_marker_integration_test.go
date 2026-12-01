//go:build integration

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"openxdr/server/deception/contract"
	"openxdr/server/ent"
	"openxdr/server/ent/decoyobservation"
	"openxdr/server/internal/testdb"
)

type runtimeMust func(method, path string, body any, status int, out any)

// deceptionRuntimeFixture 登记一个给定载体的诱饵、准入给定引擎版本并握手到运行中
func deceptionRuntimeFixture(t *testing.T, kind string, release contract.Release) (context.Context, *ent.Client, runtimeMust, string, uuid.UUID) {
	ctx, db := testdb.New(t)
	group := db.Group.Create().SetName("native-marker").SaveX(ctx)
	host := db.Asset.Create().SetHostname("web").SetGroupID(group.ID).SaveX(ctx)
	management := http.NewServeMux()
	mapSSHDecoys(management, db)
	root := http.NewServeMux()
	root.Handle("/api/deception-runtime/", DeceptionRuntime(db))
	root.Handle("/", as(&ent.User{Username: "admin", Role: "admin"}, management))
	token, instance, revision := "", uuid.NewString(), ""
	must := func(method, path string, body any, status int, out any) {
		t.Helper()
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest(method, path, bytes.NewReader(raw))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("X-Decoy-Instance", instance)
		r.Header.Set("X-Decoy-Revision", revision)
		w := httptest.NewRecorder()
		root.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
		if out != nil {
			if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
				t.Fatal(err)
			}
		}
	}
	var deployment ent.DecoyDeployment
	must("POST", "/api/decoys", map[string]any{"assetId": host.ID, "kind": kind, "profile": "decoy", "port": 18082}, 201, &deployment)
	var admitted ent.DecoyEngineRelease
	must("POST", "/api/deception/releases", release, 201, &admitted)
	var rev ent.DecoyRevision
	must("POST", "/api/decoys/"+deployment.ID.String()+"/revisions", map[string]any{"releaseId": admitted.ID, "config": contract.DefaultConfig()}, 201, &rev)
	revision = rev.ID.String()
	var issued struct {
		Token string `json:"token"`
	}
	must("POST", "/api/decoys/"+deployment.ID.String()+"/token", nil, 200, &issued)
	token = issued.Token
	base := "/api/deception-runtime/v1/deployments/" + deployment.ID.String()
	must("POST", base+"/handshake", contract.Handshake{Instance: instance, Revision: revision, Release: release}, 204, nil)
	must("POST", base+"/lease", map[string]string{"instance": instance, "state": "running"}, 204, nil)
	return ctx, db, must, base, deployment.ID
}

// 原生引擎：同代标记重复使用按已收下确认、不整批失败；无会话的观察开单只挂本条
func TestDeceptionNativeMarkerOncePerGenerationAndSessionlessReview(t *testing.T) {
	release := contract.Release{Engine: "native", Version: contract.Version, Digest: "sha256:" + strings.Repeat("e", 64), Protocol: 1, StateSchema: "native-v1"}
	ctx, db, must, base, deploymentID := deceptionRuntimeFixture(t, "http", release)
	epoch := uuid.NewString()
	seq := int64(0)
	fact := func(kind string) contract.Fact {
		seq++
		return contract.Fact{ID: uuid.NewString(), Epoch: epoch, Sequence: seq, Time: time.Now().UTC().Truncate(time.Millisecond), Kind: kind, Count: 1}
	}
	page := fact("http_page")
	marker := fact("marker_used")
	var accepted struct {
		Accepted []string `json:"accepted"`
	}
	must("POST", base+"/observations", map[string]any{"items": []contract.Fact{page, marker}}, 200, &accepted)
	if len(accepted.Accepted) != 2 {
		t.Fatalf("应全部收下: %v", accepted.Accepted)
	}
	if got := db.DecoyObservation.GetX(ctx, uuid.MustParse(page.ID)); got.IncidentID != nil {
		t.Fatal("无会话开单把同修订的其他无会话观察挂上了")
	}
	if got := db.DecoyObservation.GetX(ctx, uuid.MustParse(marker.ID)); got.IncidentID == nil {
		t.Fatal("标记使用未挂到复核单")
	}

	// 同代标记再次上报（如运行端重启后再次核实）：确认收下，不重复记、不重复开单
	again := fact("marker_used")
	next := fact("http_page")
	must("POST", base+"/observations", map[string]any{"items": []contract.Fact{again, next}}, 200, &accepted)
	if len(accepted.Accepted) != 2 {
		t.Fatalf("同代重复标记应确认收下: %v", accepted.Accepted)
	}
	if n := db.DecoyObservation.Query().Where(decoyobservation.DeploymentIDEQ(deploymentID), decoyobservation.KindEQ("marker_used")).CountX(ctx); n != 1 {
		t.Fatalf("同代标记只记一次: %d", n)
	}
	if n := db.Incident.Query().CountX(ctx); n != 1 {
		t.Fatalf("同代标记重复开单: %d", n)
	}
	if !db.DecoyObservation.Query().Where(decoyobservation.IDEQ(uuid.MustParse(next.ID))).ExistX(ctx) {
		t.Fatal("同批其他观察被丢弃")
	}
}

// 无会话的自动开单观察同一修订再次上报：挂到已有那张单上，不撞触发键唯一索引、不堵整批
func TestDeceptionSessionlessTriggerRepeatsJoinExistingReview(t *testing.T) {
	release := contract.Release{Engine: "native", Version: contract.Version, Digest: "sha256:" + strings.Repeat("d", 64), Protocol: 1, StateSchema: "native-v1"}
	ctx, db, must, base, deploymentID := deceptionRuntimeFixture(t, "ssh", release)
	epoch := uuid.NewString()
	fact := func(seq int64) contract.Fact {
		return contract.Fact{ID: uuid.NewString(), Epoch: epoch, Sequence: seq, Time: time.Now().UTC().Truncate(time.Millisecond), Kind: "ssh_marker_followed", Count: 1}
	}
	first, second := fact(1), fact(2)
	must("POST", base+"/observations", map[string]any{"items": []contract.Fact{first}}, 200, nil)
	var accepted struct {
		Accepted []string `json:"accepted"`
	}
	must("POST", base+"/observations", map[string]any{"items": []contract.Fact{second, fact(3)}}, 200, &accepted)
	if len(accepted.Accepted) != 2 {
		t.Fatalf("重复触发应全部收下: %v", accepted.Accepted)
	}
	if n := db.Incident.Query().CountX(ctx); n != 1 {
		t.Fatalf("无会话重复触发重复开单: %d", n)
	}
	a, b := db.DecoyObservation.GetX(ctx, uuid.MustParse(first.ID)), db.DecoyObservation.GetX(ctx, uuid.MustParse(second.ID))
	if a.IncidentID == nil || b.IncidentID == nil || *a.IncidentID != *b.IncidentID || b.TriggerKey != "" {
		t.Fatal("重复触发应挂到已有复核单且不占触发键")
	}
	if n := db.DecoyObservation.Query().Where(decoyobservation.DeploymentIDEQ(deploymentID)).CountX(ctx); n != 3 {
		t.Fatalf("观察数量错误: %d", n)
	}
}

// 复核单结掉后又有触发：另开一张，之后的触发挂到新单上；非触发观察照旧归到会话最近的单。有无会话都一样
func TestDeceptionTriggerAfterReviewClosedOpensAnother(t *testing.T) {
	for name, session := range map[string]string{"无会话": "", "有会话": strings.Repeat("ab", 32)} {
		for _, status := range []string{"closed", "false_positive"} {
			t.Run(name+"/"+status, func(t *testing.T) {
				release := contract.Release{Engine: "native", Version: contract.Version, Digest: "sha256:" + strings.Repeat("c", 64), Protocol: 1, StateSchema: "native-v1"}
				ctx, db, must, base, _ := deceptionRuntimeFixture(t, "ssh", release)
				epoch, seq := uuid.NewString(), int64(0)
				send := func(kind string) *uuid.UUID {
					t.Helper()
					seq++
					f := contract.Fact{ID: uuid.NewString(), Epoch: epoch, Sequence: seq, Time: time.Now().UTC().Truncate(time.Millisecond), Kind: kind, Session: session, Count: 1}
					must("POST", base+"/observations", map[string]any{"items": []contract.Fact{f}}, 200, nil)
					return db.DecoyObservation.GetX(ctx, uuid.MustParse(f.ID)).IncidentID
				}
				first := send("ssh_marker_followed")
				if again := send("ssh_marker_followed"); first == nil || again == nil || *again != *first {
					t.Fatalf("单还开着应挂到同一张：%v %v", first, again)
				}
				db.Incident.UpdateOneID(*first).SetStatus(status).SetResolvedAt(time.Now()).ExecX(ctx)
				second, third := send("ssh_marker_followed"), send("ssh_marker_followed")
				if second == nil || *second == *first || third == nil || *third != *second {
					t.Fatalf("结单后应只另开一张：%v → %v %v", first, second, third)
				}
				if n := db.Incident.Query().CountX(ctx); n != 2 {
					t.Fatalf("应有 2 张复核单，实际 %d", n)
				}
				db.Incident.UpdateOneID(*second).SetStatus(status).SetResolvedAt(time.Now()).ExecX(ctx)
				other := send("ssh_authentication_attempt")
				if (session == "") != (other == nil) || other != nil && *other != *second {
					t.Fatalf("非触发观察不该另开单：%v", other)
				}
				if fourth := send("ssh_marker_followed"); fourth == nil || *fourth == *second {
					t.Fatalf("第二张也结掉后应再开：%v", fourth)
				}
			})
		}
	}
}
