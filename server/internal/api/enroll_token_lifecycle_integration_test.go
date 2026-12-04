//go:build integration

package api

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"openxdr/server/ent"
	"openxdr/server/ent/auditlog"
	"openxdr/server/internal/audit"
	"openxdr/server/internal/auth"
	"openxdr/server/internal/enroll"
	"openxdr/server/internal/testdb"
)

func TestEnrollTokenLifecycle(t *testing.T) {
	ctx, db := testdb.New(t)
	svc := &enroll.Service{DB: db, GRPCURL: "https://srv:8081"}
	h := EnrollTokens(db, svc, enroll.NewDists(""))
	group := db.Group.Create().SetName("east").SaveX(ctx)
	other := db.Group.Create().SetName("west").SaveX(ctx)
	owner := db.User.Create().SetUsername("east-admin").SetPasswordHash("unused").SetRole("viewer").SaveX(ctx)
	west := db.User.Create().SetUsername("west-admin").SetPasswordHash("unused").SetRole("viewer").SaveX(ctx)
	db.GroupMember.Create().SetGroupID(group.ID).SetUserID(owner.ID).SetRole("admin").ExecX(ctx)
	db.GroupMember.Create().SetGroupID(other.ID).SetUserID(west.ID).SetRole("admin").ExecX(ctx)
	const base = "/api/enroll-tokens"
	list := base + "?groupId=" + group.ID.String()
	request := func(t *testing.T, user *ent.User, method, path, body string, code int) []byte {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(audit.WithActor(auth.WithUser(ctx, user), user.Username))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != code {
			t.Fatalf("%s %s 返回 %d，期望 %d", method, path, w.Code, code)
		}
		return w.Body.Bytes()
	}
	t.Run("invalid_identifiers_and_input", func(t *testing.T) {
		request(t, owner, "GET", base+"?groupId=bad", "", 400)
		request(t, owner, "DELETE", base+"/bad", "", 404)
		request(t, owner, "DELETE", base+"/"+uuid.NewString(), "", 404)
		request(t, owner, "POST", base, "{", 400)
		if db.EnrollToken.Query().CountX(ctx) != 0 {
			t.Fatal("无效输入创建了令牌")
		}
	})
	t.Run("default_ttl_list_scope_and_revocation", func(t *testing.T) {
		_, _, err := svc.Issue(ctx, other.ID, west.Username, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		var issued enrollTokenRow
		start := time.Now().UTC().Truncate(time.Microsecond)
		payload := request(t, owner, "POST", base, `{"groupId":"`+group.ID.String()+`"}`, 201)
		if err := json.Unmarshal(payload, &issued); err != nil {
			t.Fatal(err)
		}
		if issued.Token == "" || issued.ID == uuid.Nil || issued.Kind != enroll.KindAgent || issued.GroupID != group.ID || issued.CreatedBy != owner.Username || issued.ExpiresAt.Before(start.Add(7*24*time.Hour)) || issued.ExpiresAt.After(time.Now().Add(7*24*time.Hour)) {
			t.Fatal("签发结果的身份、用途或默认有效期错误")
		}
		path := base + "/" + issued.ID.String()
		request(t, west, "GET", list, "", 403)
		request(t, west, "DELETE", path, "", 403)
		checkList := func(revoked bool) {
			t.Helper()
			b := request(t, owner, "GET", list, "", 200)
			var rows []enrollTokenRow
			if err := json.Unmarshal(b, &rows); err != nil {
				t.Fatal(err)
			}
			if len(rows) != 1 || rows[0].ID != issued.ID || rows[0].Revoked != revoked || strings.Contains(string(b), issued.Token) || strings.Contains(string(b), `"token":`) {
				t.Fatal("列表归组、令牌脱敏或撤销状态异常")
			}
		}
		checkList(false)
		request(t, owner, "DELETE", path, "", 204)
		checkList(true)
		_, _, err = svc.Enroll(ctx, issued.Token, enroll.Request{Hostname: "fresh", OS: "linux"})
		if !errors.Is(err, enroll.ErrToken) {
			t.Fatalf("已撤销令牌接入返回 %v", err)
		}
		for _, action := range []string{"enroll_token_created", "enroll_token_revoked"} {
			if n := db.AuditLog.Query().Where(auditlog.ActionEQ(action), auditlog.UsernameEQ(owner.Username), auditlog.TargetEQ(issued.ID.String())).CountX(ctx); n != 1 {
				t.Fatalf("%s 有 %d 条审计", action, n)
			}
		}
	})
}
