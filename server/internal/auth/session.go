package auth

import (
	"context"
	"errors"
	"time"

	"entgo.io/ent/dialect/sql"
	"openxdr/server/ent"
	"openxdr/server/ent/session"
	"openxdr/server/ent/user"
)

var errCredentialsChanged = errors.New("登录期间账号已删除或密码已变更")

// issueSession 在用户行锁保护下复核已验证的密码并签发会话。
// bcrypt 在事务外执行，避免慢哈希长时间占锁；改密事务必须在同一行锁下吊销会话。
func issueSession(ctx context.Context, db *ent.Client, verified *ent.User, tokenHash string) error {
	tx, err := db.Tx(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	current, err := tx.User.Query().Where(user.IDEQ(verified.ID)).
		Where(func(s *sql.Selector) { s.ForUpdate() }).Only(ctx)
	if ent.IsNotFound(err) {
		return errCredentialsChanged
	}
	if err != nil {
		return err
	}
	if current.PasswordHash != verified.PasswordHash {
		return errCredentialsChanged
	}
	if _, err := tx.Session.Delete().
		Where(session.UserIDEQ(current.ID), session.ExpiresAtLT(time.Now())).Exec(ctx); err != nil {
		return err
	}
	if err := tx.Session.Create().SetTokenHash(tokenHash).SetUserID(current.ID).
		SetExpiresAt(time.Now().Add(sessionTTL)).Exec(ctx); err != nil {
		return err
	}
	return tx.Commit()
}
