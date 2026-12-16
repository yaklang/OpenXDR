// Package auditchain 审计日志防篡改。2026-11-03 的攻击者拿到数据库后第一件事就是读我们的告警，
// 能读就能删：只拿到数据库的人不该能悄悄抹掉审计。
//
//   - 封存：单活任务把还没封存的审计按 (ts, id) 顺序编号，seal = HMAC(密钥, 前一条的 seal ‖ 本条内容)。
//     密钥由指令签名私钥派生，不在库里，只拿到数据库的人算不出 seal
//   - 校验：编号必须连续、每条 seal 都对得上；改一条、删中间一条，链就在那里断开，出 xdr:audit-tamper（5 级）
//   - 删尾：最新编号经 Prometheus 指标 openxdr_audit_sealed_seq 存到集群外的监控里，编号倒退看得出来
//
// 写入路径不用改：audit.Log、事务里的 Checked、直接写 SQL 的几处都照旧插入，封存是事后补上的。
// 还没封存的几秒钟里改动不会被发现，这是异步封存的代价。
package auditchain

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"time"

	"openxdr/server/ent"
	"openxdr/server/ent/alert"
	entasset "openxdr/server/ent/asset"
	"openxdr/server/internal/sigma"
)

// batch 每轮最多封存多少条
const batch = 500

// verifyEvery 全量校验的间隔；审计量级很小（生产三周六千多条），全量走一遍很便宜
const verifyEvery = 10 * time.Minute

// Key 由指令签名私钥派生审计链密钥：两个节点是同一把签名私钥，派生出同一把链密钥
func Key(signer ed25519.PrivateKey) []byte {
	sum := sha256.Sum256(append([]byte("openxdr-audit-chain-v1\x00"), signer.Seed()...))
	return sum[:]
}

type Sealer struct {
	SQL      *sql.DB
	DB       *ent.Client
	Key      []byte
	Interval time.Duration

	lastVerify time.Time
}

func (s *Sealer) Run(ctx context.Context) {
	t := time.NewTicker(s.Interval)
	defer t.Stop()
	for {
		if err := s.Tick(ctx); err != nil && ctx.Err() == nil {
			slog.Error("审计链本轮失败", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Tick 封存新写入的审计；到时间就全量校验一遍，断了就告警
func (s *Sealer) Tick(ctx context.Context) error {
	if _, err := s.Seal(ctx); err != nil {
		return err
	}
	if time.Since(s.lastVerify) < verifyEvery {
		return nil
	}
	s.lastVerify = time.Now()
	broken, why, err := Verify(ctx, s.SQL, s.Key)
	if err != nil || broken == 0 {
		return err
	}
	return s.alarm(ctx, broken, why)
}

// Seal 封存一批，返回封存的条数。事务里拿咨询锁：单活切换的空档里两个节点也不会编出两条同号的链
func (s *Sealer) Seal(ctx context.Context) (int, error) {
	tx, err := s.SQL.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('openxdr-audit-chain',0))`); err != nil {
		return 0, err
	}
	if err := s.requeueUnsealed(ctx, tx); err != nil {
		return 0, err
	}
	var seq int64
	var prev string
	err = tx.QueryRowContext(ctx, `SELECT seq, seal FROM audit_logs WHERE seq IS NOT NULL ORDER BY seq DESC LIMIT 1`).Scan(&seq, &prev)
	if err != nil && err != sql.ErrNoRows {
		return 0, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, ts, username, action, COALESCE(target,''), COALESCE(detail,''), remote_addr
FROM audit_logs WHERE seq IS NULL ORDER BY ts, id LIMIT $1`, batch)
	if err != nil {
		return 0, err
	}
	var pending []entry
	for rows.Next() {
		var e entry
		if err := rows.Scan(&e.id, &e.ts, &e.user, &e.action, &e.target, &e.detail, &e.remote); err != nil {
			rows.Close()
			return 0, err
		}
		pending = append(pending, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, e := range pending {
		seq++
		e.seq = seq
		prev = e.seal(s.Key, prev)
		if _, err := tx.ExecContext(ctx, `UPDATE audit_logs SET seq=$2, seal=$3 WHERE id=$1`, e.id, seq, prev); err != nil {
			return 0, err
		}
	}
	return len(pending), tx.Commit()
}

// requeueUnsealed 有编号却没有 seal 的记录不是封存写出来的（绕过封存直接写库）：不处理的话下一条接不上，
// 封存就永远卡在这里。先告警留痕，再清掉编号按未封存记录重新排队，内容不动。
// 告警在提交前发出，告警失败整轮回滚、下一轮重来，不会悄悄修好。
func (s *Sealer) requeueUnsealed(ctx context.Context, tx *sql.Tx) error {
	var n int
	var first sql.NullInt64
	var firstID sql.NullString
	err := tx.QueryRowContext(ctx, `WITH c AS (UPDATE audit_logs SET seq=NULL WHERE seq IS NOT NULL AND seal IS NULL RETURNING seq, id)
SELECT count(*), min(seq), (SELECT id::text FROM c ORDER BY seq LIMIT 1) FROM c`).Scan(&n, &first, &firstID)
	if err != nil || n == 0 {
		return err
	}
	return s.alarm(ctx, first.Int64, fmt.Sprintf("%d 条记录有编号却没有 seal（最小编号 %d，记录 %s），疑似绕过封存直接写库；已清掉编号重新排队封存，内容未动",
		n, first.Int64, firstID.String))
}

type entry struct {
	seq                                  int64
	id                                   string
	ts                                   time.Time
	user, action, target, detail, remote string
}

// seal 本条的 HMAC：前一条的 seal 加本条全部字段（含编号），字段之间用 \0 分隔
func (e entry) seal(key []byte, prev string) string {
	m := hmac.New(sha256.New, key)
	for _, f := range []string{prev, strconv.FormatInt(e.seq, 10), e.id, e.ts.UTC().Format(time.RFC3339Nano),
		e.user, e.action, e.target, e.detail, e.remote} {
		m.Write([]byte(f))
		m.Write([]byte{0})
	}
	return hex.EncodeToString(m.Sum(nil))
}

// Verify 按编号走一遍已封存的审计：编号从 1 起连续、每条 seal（含第 1 条）都对得上。
// 返回第一处断开的编号与原因，完好返回 0。
func Verify(ctx context.Context, db *sql.DB, key []byte) (int64, string, error) {
	rows, err := db.QueryContext(ctx, `SELECT seq, COALESCE(seal,''), id, ts, username, action, COALESCE(target,''), COALESCE(detail,''), remote_addr
FROM audit_logs WHERE seq IS NOT NULL ORDER BY seq`)
	if err != nil {
		return 0, "", err
	}
	defer rows.Close()
	var prev string
	var expect int64 = 1
	for rows.Next() {
		var e entry
		var seal string
		if err := rows.Scan(&e.seq, &seal, &e.id, &e.ts, &e.user, &e.action, &e.target, &e.detail, &e.remote); err != nil {
			return 0, "", err
		}
		if e.seq != expect {
			return expect, fmt.Sprintf("编号 %d 到 %d 之间的记录不见了", expect, e.seq-1), nil
		}
		if !hmac.Equal([]byte(e.seal(key, prev)), []byte(seal)) {
			// 第 1 条就对不上时，若第 2 条沿用库里第 1 条的 seal 仍算不对，多半是换了签名私钥而非单条篡改
			if e.seq == 1 && rows.Next() {
				var next entry
				var nextSeal string
				if err := rows.Scan(&next.seq, &nextSeal, &next.id, &next.ts, &next.user, &next.action, &next.target, &next.detail, &next.remote); err != nil {
					return 0, "", err
				}
				if next.seq == 2 && !hmac.Equal([]byte(next.seal(key, seal)), []byte(nextSeal)) {
					return 1, "第 1 条及后续记录均与当前密钥不匹配，疑似更换了 COMMAND_SIGNING_KEY_FILE（若确认非篡改，请恢复原私钥或重置审计链封存列）", nil
				}
			}
			return e.seq, fmt.Sprintf("第 %d 条记录的内容或前一条被改过", e.seq), nil
		}
		prev, expect = seal, e.seq+1
	}
	return 0, "", rows.Err()
}

// alarm 审计链断开：同一处断开一天只报一次
func (s *Sealer) alarm(ctx context.Context, broken int64, why string) error {
	detail := fmt.Sprintf("审计链在第 %d 条断开：%s。若非合法换钥或维护操作，请核查数据库写权限与签名私钥变更记录", broken, why)
	seen, err := s.DB.Alert.Query().Where(alert.RuleIDEQ(sigma.RuleAuditTamper), alert.DetailEQ(detail),
		alert.TsGTE(time.Now().Add(-24*time.Hour))).Exist(ctx)
	if err != nil || seen {
		return err
	}
	now := time.Now()
	create := s.DB.Alert.Create().SetTs(now).SetLastTs(now).SetRuleID(sigma.RuleAuditTamper).SetSeverity(5).SetDetail(detail)
	if name, err := os.Hostname(); err == nil {
		if a, err := s.DB.Asset.Query().Where(entasset.HostnameEQ(name)).Only(ctx); err == nil {
			create.SetAssetID(a.ID)
		}
	}
	slog.Error("审计链断开", "seq", broken, "why", why)
	return create.Exec(ctx)
}

// SealedSeq 已封存的最大编号，给 Prometheus：存在集群外的监控里，编号倒退说明尾部被删
func SealedSeq(ctx context.Context, db *sql.DB) float64 {
	var seq sql.NullInt64
	if err := db.QueryRowContext(ctx, `SELECT max(seq) FROM audit_logs`).Scan(&seq); err != nil {
		return -1
	}
	return float64(seq.Int64)
}
