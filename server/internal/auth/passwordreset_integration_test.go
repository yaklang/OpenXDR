//go:build integration

package auth_test

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
	"openxdr/server/ent"
	"openxdr/server/ent/auditlog"
	"openxdr/server/ent/session"
	"openxdr/server/ent/user"
)

type loginResult struct {
	response *http.Response
	err      error
}

func startPasswordLogin(ts *httptest.Server) <-chan loginResult {
	done := make(chan loginResult, 1)
	go func() {
		resp, err := http.Post(ts.URL+"/api/login", "application/json", strings.NewReader(`{"username":"viewer","password":"password1"}`))
		done <- loginResult{resp, err}
	}()
	return done
}

func awaitPasswordLogin(t *testing.T, done <-chan loginResult) *http.Response {
	t.Helper()
	select {
	case result := <-done:
		if result.err != nil {
			t.Fatal(result.err)
		}
		result.response.Body.Close()
		return result.response
	case <-time.After(10 * time.Second):
		t.Fatal("等待登录响应超时")
		return nil
	}
}

func awaitPasswordBarrier(t *testing.T, entered <-chan struct{}) {
	t.Helper()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("登录没有到达并发测试屏障")
	}
}

// 旧密码已被读取，重置先提交：后续登录必须重新核对并拒绝旧凭据。
func TestPasswordResetRejectsStaleLogin(t *testing.T) {
	ctx, db, ts := setup(t)
	admin := login(t, ts, "admin", "password1")
	oldCookie := login(t, ts, "viewer", "password1")
	target := db.User.Query().Where(user.UsernameEQ("viewer")).OnlyX(ctx)
	entered, release := make(chan struct{}), make(chan struct{})
	var paused atomic.Bool
	var once sync.Once
	defer once.Do(func() { close(release) })
	db.User.Intercept(ent.InterceptFunc(func(next ent.Querier) ent.Querier {
		return ent.QuerierFunc(func(ctx context.Context, query ent.Query) (ent.Value, error) {
			value, err := next.Query(ctx, query)
			if users, ok := value.([]*ent.User); err == nil && ok && len(users) == 1 && users[0].ID == target.ID && paused.CompareAndSwap(false, true) {
				close(entered)
				select {
				case <-release:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return value, err
		})
	}))
	done := startPasswordLogin(ts)
	awaitPasswordBarrier(t, entered)
	code, body := send(t, ts, admin, http.MethodPost, "/api/users/"+target.ID.String()+"/password", `{"password":"newpassword"}`)
	if code != http.StatusNoContent {
		t.Fatalf("改密失败：%d %s", code, body)
	}
	once.Do(func() { close(release) })
	resp := awaitPasswordLogin(t, done)
	if resp.StatusCode != http.StatusUnauthorized || len(resp.Cookies()) != 0 {
		t.Fatalf("重置后的旧密码请求必须拒绝且不发 cookie：%d", resp.StatusCode)
	}
	if count := db.Session.Query().Where(session.UserIDEQ(target.ID)).CountX(ctx); count != 0 {
		t.Fatalf("旧密码请求留下了 %d 条会话", count)
	}
	if r := request(t, ts, http.MethodGet, "/api/me", oldCookie); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("旧会话未吊销：%d", r.StatusCode)
	}
	login(t, ts, "viewer", "newpassword")
}

// 登录先持锁：重置必须等待会话提交，并在返回成功前将其吊销。
func TestPasswordResetWaitsForSessionIssuance(t *testing.T) {
	ctx, db, ts := setup(t)
	admin := login(t, ts, "admin", "password1")
	target := db.User.Query().Where(user.UsernameEQ("viewer")).OnlyX(ctx)
	entered, release := make(chan struct{}), make(chan struct{})
	var paused atomic.Bool
	var once sync.Once
	defer once.Do(func() { close(release) })
	db.Session.Use(func(next ent.Mutator) ent.Mutator {
		return ent.MutateFunc(func(ctx context.Context, mutation ent.Mutation) (ent.Value, error) {
			if m, ok := mutation.(*ent.SessionMutation); ok && m.Op().Is(ent.OpCreate) {
				if id, ok := m.UserID(); ok && id == target.ID && paused.CompareAndSwap(false, true) {
					close(entered)
					select {
					case <-release:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
			}
			return next.Mutate(ctx, mutation)
		})
	})
	done := startPasswordLogin(ts)
	awaitPasswordBarrier(t, entered)
	reset := make(chan loginResult, 1)
	go func() {
		req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/users/"+target.ID.String()+"/password", strings.NewReader(`{"password":"newpassword"}`))
		if err != nil {
			reset <- loginResult{err: err}
			return
		}
		req.AddCookie(admin)
		resp, err := http.DefaultClient.Do(req)
		reset <- loginResult{resp, err}
	}()
	waitForPasswordResetLock(t, reset)
	once.Do(func() { close(release) })
	resp := awaitPasswordLogin(t, done)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("先提交的登录失败：%d", resp.StatusCode)
	}
	if result := awaitPasswordLogin(t, reset); result.StatusCode != http.StatusNoContent {
		t.Fatalf("重置失败：%d", result.StatusCode)
	}
	if count := db.Session.Query().Where(session.UserIDEQ(target.ID)).CountX(ctx); count != 0 {
		t.Fatalf("重置未吊销并发登录留下的 %d 条会话", count)
	}
	for _, cookie := range resp.Cookies() {
		if r := request(t, ts, http.MethodGet, "/api/me", cookie); r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("并发登录 cookie 在重置后仍有效：%d", r.StatusCode)
		}
	}
	login(t, ts, "viewer", "newpassword")
}

// 观察真实 PostgreSQL 锁等待，避免靠固定延时假设两个请求的执行顺序。
func waitForPasswordResetLock(t *testing.T, reset <-chan loginResult) {
	t.Helper()
	db, err := sql.Open("pgx", os.Getenv("INTEGRATION_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var blocked bool
		err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE 'UPDATE "users" SET %' AND cardinality(pg_blocking_pids(pid))>0)`).Scan(&blocked)
		if err != nil {
			t.Fatal(err)
		}
		if blocked {
			return
		}
		select {
		case result := <-reset:
			if result.response != nil {
				result.response.Body.Close()
			}
			t.Fatalf("登录会话尚未提交，重置已提前结束：%v", result.err)
		case <-ctx.Done():
			t.Fatal("没有观察到密码重置等待登录持有的用户行锁")
		case <-ticker.C:
		}
	}
}

func TestPasswordResetRollsBackOnFailure(t *testing.T) {
	for _, stage := range []string{"revoke", "audit"} {
		t.Run(stage, func(t *testing.T) {
			ctx, db, ts := setup(t)
			admin := login(t, ts, "admin", "password1")
			oldCookie := login(t, ts, "viewer", "password1")
			target := db.User.Query().Where(user.UsernameEQ("viewer")).OnlyX(ctx)
			fail := func(next ent.Mutator) ent.Mutator {
				return ent.MutateFunc(func(ctx context.Context, m ent.Mutation) (ent.Value, error) {
					return nil, errors.New("模拟重置事务失败")
				})
			}
			if stage == "revoke" {
				db.Session.Use(fail)
			} else {
				db.AuditLog.Use(fail)
			}
			code, _ := send(t, ts, admin, http.MethodPost, "/api/users/"+target.ID.String()+"/password", `{"password":"newpassword"}`)
			if code != http.StatusInternalServerError {
				t.Fatalf("事务失败应返回 500：%d", code)
			}
			current := db.User.GetX(ctx, target.ID)
			if bcrypt.CompareHashAndPassword([]byte(current.PasswordHash), []byte("password1")) != nil {
				t.Fatal("重置失败后密码没有回滚")
			}
			if r := request(t, ts, http.MethodGet, "/api/me", oldCookie); r.StatusCode != http.StatusOK {
				t.Fatalf("重置失败后既有会话没有保留：%d", r.StatusCode)
			}
			if count := db.AuditLog.Query().Where(auditlog.ActionEQ("user_password_reset")).CountX(ctx); count != 0 {
				t.Fatal("失败的重置留下了成功审计")
			}
		})
	}
}
