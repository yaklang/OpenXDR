package vtlookup

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

type Service struct {
	DB      *sql.DB
	Key     func(context.Context) string
	Client  *http.Client
	BaseURL string
	// Quota 每分钟、每天的查询上限，每次查询取当前值；nil 按 0（不查）
	Quota func() (perMinute, perDay int)
}

type quota struct {
	Minute     string `json:"minute"`
	Day        string `json:"day"`
	MinuteUsed int    `json:"minuteUsed"`
	DayUsed    int    `json:"dayUsed"`
}

func (q *quota) reserve(now time.Time, minute, day int) error {
	m, d := now.UTC().Format("2006-01-02T15:04"), now.UTC().Format("2006-01-02")
	if q.Minute != m {
		q.Minute, q.MinuteUsed = m, 0
	}
	if q.Day != d {
		q.Day, q.DayUsed = d, 0
	}
	if minute <= 0 || day <= 0 || q.MinuteUsed >= minute || q.DayUsed >= day {
		return ErrQuota
	}
	q.MinuteUsed++
	q.DayUsed++
	return nil
}

// Lookup 的缓存和额度跨节点共享；额度先预留，响应不确定时也计费，不重复花额度。
func (s *Service) Lookup(ctx context.Context, hash string) (Result, error) {
	normalized, err := NormalizeHash(hash)
	if err != nil {
		return Result{}, err
	}
	key := ""
	if s.Key != nil {
		key = s.Key(ctx)
	}
	if key == "" {
		return Result{}, ErrDisabled
	}
	conn, err := s.DB.Conn(ctx)
	if err != nil {
		return Result{}, err
	}
	defer conn.Close()
	// 同哈希查询串行（避免并发重复花额度），不同哈希可并行；HTTP 查询期间只持有该哈希的 advisory lock，
	// 额度记录用全局锁短暂读写。锁都挂在同一条连接上，释放失败按坏连接丢弃以免泄漏。
	hashLock := "openxdr:vtfile-query:" + normalized
	if _, err = conn.ExecContext(ctx, `SELECT pg_advisory_lock(hashtextextended($1,0))`, hashLock); err != nil {
		return Result{}, err
	}
	defer unlockAdvisory(conn, hashLock)
	cacheID := "vtfile:cache:" + normalized
	var result Result
	var raw []byte
	err = conn.QueryRowContext(ctx, `SELECT value FROM settings WHERE id=$1`, cacheID).Scan(&raw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return result, err
	}
	if err == nil && json.Unmarshal(raw, &result) == nil && time.Now().Before(result.ExpiresAt) {
		result.Cached = true
		return result, nil
	}
	// 额度检查与预留短暂持有全局锁，避免多哈希并发超额
	if _, err = conn.ExecContext(ctx, `SELECT pg_advisory_lock(hashtextextended('openxdr:vtfile-quota',0))`); err != nil {
		return Result{}, err
	}
	unlockedQuota := false
	unlockQuota := func() {
		if unlockedQuota {
			return
		}
		unlockedQuota = true
		unlockAdvisory(conn, "openxdr:vtfile-quota")
	}
	defer unlockQuota()
	var q quota
	err = conn.QueryRowContext(ctx, `SELECT value FROM settings WHERE id='vtfile:quota'`).Scan(&raw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return result, err
	}
	if err == nil && json.Unmarshal(raw, &q) != nil {
		return Result{}, errors.New("VirusTotal 额度记录损坏，拒绝查询")
	}
	var minute, day int
	if s.Quota != nil {
		minute, day = s.Quota()
	}
	if err = q.reserve(time.Now(), minute, day); err != nil {
		return Result{}, err
	}
	if err = save(ctx, conn, "vtfile:quota", q); err != nil {
		return Result{}, err
	}
	unlockQuota()
	result, err = Query(ctx, s.Client, s.BaseURL, key, normalized)
	if err != nil {
		return Result{}, err
	}
	if err = save(ctx, conn, cacheID, result); err != nil {
		return Result{}, err
	}
	// 缓存只保留两天，避免过期查询记录长期占用 settings。
	if _, err = conn.ExecContext(ctx, `DELETE FROM settings WHERE id LIKE 'vtfile:cache:%' AND updated_at < now()-interval '2 days'`); err != nil {
		return Result{}, err
	}
	return result, nil
}

// unlockAdvisory 释放会话级 advisory lock；失败按坏连接丢弃，避免连接归还池后锁残留。
func unlockAdvisory(conn *sql.Conn, key string) {
	unlock, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := conn.ExecContext(unlock, `SELECT pg_advisory_unlock(hashtextextended($1,0))`, key); err != nil {
		_ = conn.Raw(func(any) error { return driver.ErrBadConn })
	}
}

func save(ctx context.Context, conn *sql.Conn, id string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = conn.ExecContext(ctx, `INSERT INTO settings(id,value,updated_at) VALUES($1,$2::jsonb,now()) ON CONFLICT(id) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`, id, string(raw))
	return err
}
