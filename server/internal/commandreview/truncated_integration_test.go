//go:build integration

package commandreview

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"openxdr/server/internal/commandgate"
	"openxdr/server/internal/response"
	"openxdr/server/internal/testdb"
)

// 截断的回复里就算有完整的批准 JSON，也不能放行命令；同一份回复正常结束时才批准
func TestReviewRejectsTruncatedApproval(t *testing.T) {
	ctx, db := testdb.New(t)
	g := db.Group.Create().SetName("g").SaveX(ctx)
	host := db.Asset.Create().SetHostname("web-01").SetGroupID(g.ID).SaveX(ctx)
	s := db.AgentSession.Create().SetKind("chat").SetGroupID(g.ID).SetInitiator("admin").SetModel("m").SaveX(ctx)
	finish := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"{\"approve\":true,\"reason\":\"ok\"}"},"finish_reason":"`+finish+`"}]}`)
	}))
	defer srv.Close()
	cmd := "echo x"
	r := &Reviewer{DB: db, Endpoint: func() (string, string) { return srv.URL, "" }}
	for _, c := range []struct {
		finish string
		want   bool
	}{{"length", false}, {"stop", true}} {
		finish = c.finish
		ok, _, err := r.Review(ctx, commandgate.Request{SessionID: &s.ID, Command: response.Request{AssetID: host.ID, Cmd: &cmd, TimeoutMS: 30000}})
		if ok != c.want || (err == nil) != c.want {
			t.Errorf("finish_reason=%s：批准=%v err=%v", c.finish, ok, err)
		}
	}
}
