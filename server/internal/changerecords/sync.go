package changerecords

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/changerecord"
	"openxdr/server/ent/changerecordasset"
	"openxdr/server/ent/changesource"
	"openxdr/server/internal/cluster"
)

const (
	DefaultSyncInterval = 5 * time.Minute
	// InitialLookback 首次接入仓库时的回溯窗口，覆盖近两周运维变更而不爬全量历史。
	InitialLookback = 14 * 24 * time.Hour
	// RelinkWindow 每次同步顺带用最新资产快照重算关联的近期窗口，新纳管资产也能补上近期提交。
	RelinkWindow    = 30 * 24 * time.Hour
	cursorOverlap   = time.Minute
	perPageCommits  = 100
	maxPagesPerSync = 10
)

// Syncer 变更记录源的单活增量同步器。
type Syncer struct {
	DB       *ent.Client
	SQL      *sql.DB
	Cipher   *TokenCipher
	HTTP     *http.Client
	BaseURL  string
	Interval time.Duration
	Now      func() time.Time
}

func (s *Syncer) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Syncer) baseURL() string {
	if s.BaseURL != "" {
		return s.BaseURL
	}
	return DefaultGitHubBaseURL
}

func (s *Syncer) interval() time.Duration {
	if s.Interval > 0 {
		return s.Interval
	}
	return DefaultSyncInterval
}

// Run 集群单活主循环：启动先跑一轮增量拉取，之后按周期拉取全部已启用来源。
func (s *Syncer) Run(ctx context.Context) {
	ticker := time.NewTicker(s.interval())
	defer ticker.Stop()
	for {
		if err := s.SyncAll(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("同步外部变更记录失败", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// SyncAll 同步全部已启用的变更记录源，并补齐近 30 天记录与新纳管资产的关联。
func (s *Syncer) SyncAll(ctx context.Context) error {
	sources, err := s.DB.ChangeSource.Query().Where(changesource.EnabledEQ(true)).Order(ent.Asc(changesource.FieldCreatedAt)).All(ctx)
	if err != nil {
		return err
	}
	var firstErr error
	for _, src := range sources {
		if _, err := s.SyncSource(ctx, src.ID); err != nil {
			slog.Warn("同步单个变更记录源失败", "repo", src.Repo, "err", err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	if len(sources) > 0 {
		if err := s.RelinkRecent(ctx, s.now().Add(-RelinkWindow)); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// SyncSource 按 since_cursor 增量拉取单个来源，与周期循环按源级锁互斥。
func (s *Syncer) SyncSource(ctx context.Context, id uuid.UUID) (int, error) {
	var added int
	run := func() error {
		var err error
		added, err = s.syncSourceLocked(ctx, id)
		return err
	}
	if s.SQL != nil {
		if err := cluster.WithLock(ctx, s.SQL, "change-source:"+id.String(), run); err != nil {
			return 0, err
		}
		return added, nil
	}
	err := run()
	return added, err
}

func (s *Syncer) syncSourceLocked(ctx context.Context, id uuid.UUID) (int, error) {
	src, err := s.DB.ChangeSource.Get(ctx, id)
	if err != nil {
		return 0, err
	}
	now := s.now().UTC()
	recordFailure := func(cause error) (int, error) {
		msg := sanitizeSingleLine(cause.Error(), 240)
		_ = s.DB.ChangeSource.UpdateOneID(src.ID).
			SetLastAttemptedAt(now).
			SetLastError(msg).
			Exec(ctx)
		return 0, cause
	}
	if src.Provider != ProviderGitHub {
		return recordFailure(errors.New("不支持的变更记录源类型: " + src.Provider))
	}
	token, err := OpenToken(s.Cipher, src)
	if err != nil {
		return recordFailure(err)
	}
	snap, err := LoadSnapshot(ctx, s.DB, now)
	if err != nil {
		return recordFailure(err)
	}

	since := now.Add(-InitialLookback)
	if src.SinceCursor != nil && !src.SinceCursor.IsZero() {
		since = src.SinceCursor.Add(-cursorOverlap)
	}

	// GitHub 从新到旧返回：窗口内超过 maxPagesPerSync 页时读不到最旧的那段，游标永远推不动。
	// 这时把窗口上沿折半（since 不变）直到一轮读得完，游标推进到窗口上沿，下一轮从那里接着往新拉。
	until := time.Time{} // 零值：到现在
	summaries, complete, err := s.listWindow(ctx, src, token, since, until)
	for span := now.Sub(since); err == nil && !complete && span > 2*cursorOverlap; {
		span /= 2
		until = since.Add(span)
		summaries, complete, err = s.listWindow(ctx, src, token, since, until)
	}
	if err != nil {
		return recordFailure(err)
	}

	// 批量筛掉已入库的 SHA，避免重叠窗口内重复拉取单条详情。
	known := map[string]bool{}
	if len(summaries) > 0 {
		shas := make([]string, 0, len(summaries))
		for _, item := range summaries {
			shas = append(shas, item.SHA)
		}
		existing, err := s.DB.ChangeRecord.Query().
			Where(changerecord.SourceIDEQ(src.ID), changerecord.ShaIn(shas...)).
			Select(changerecord.FieldSha).
			Strings(ctx)
		if err != nil {
			return recordFailure(err)
		}
		for _, sha := range existing {
			known[sha] = true
		}
	}

	maxTS := time.Time{}
	if src.SinceCursor != nil {
		maxTS = src.SinceCursor.UTC()
	}
	added := 0
	// 从旧到新入库，便于故障中断时按时间顺序推进。
	for i := len(summaries) - 1; i >= 0; i-- {
		item := summaries[i]
		if item.CommittedAt.After(maxTS) {
			maxTS = item.CommittedAt
		}
		if known[item.SHA] {
			continue
		}
		detail, err := getGitHubCommit(ctx, s.HTTP, s.baseURL(), src.Repo, item.SHA, token)
		if err != nil {
			return recordFailure(err)
		}
		if detail.CommittedAt.After(maxTS) {
			maxTS = detail.CommittedAt
		}
		saved, err := s.saveCommit(ctx, src, detail, snap)
		if err != nil {
			return recordFailure(err)
		}
		if saved {
			added++
		}
		known[item.SHA] = true
	}

	upd := s.DB.ChangeSource.UpdateOneID(src.ID).
		SetLastAttemptedAt(now).
		SetLastSyncedAt(now).
		SetLastError("")
	// 仅在本窗口全部分页都读完时推进游标，防止单轮超 maxPagesPerSync 时漏掉更早分页；
	// 窗口被折半过就推进到窗口上沿，窗口内没有提交也要往前走。
	switch {
	case complete && !until.IsZero():
		upd.SetSinceCursor(until)
	case complete:
		if maxTS.IsZero() {
			maxTS = now.Add(-cursorOverlap)
		}
		upd.SetSinceCursor(maxTS)
	}
	if err := upd.Exec(ctx); err != nil {
		return added, err
	}
	return added, nil
}

// listWindow 拉 [since, until] 内的提交列表，最多 maxPagesPerSync 页；complete 表示读到了最后一页
func (s *Syncer) listWindow(ctx context.Context, src *ent.ChangeSource, token string, since, until time.Time) ([]CommitSummary, bool, error) {
	var summaries []CommitSummary
	for page := 1; page <= maxPagesPerSync; page++ {
		batch, err := listGitHubCommits(ctx, s.HTTP, s.baseURL(), src.Repo, src.Branch, token, since, until, page, perPageCommits)
		if err != nil {
			return nil, false, err
		}
		summaries = append(summaries, batch...)
		if len(batch) < perPageCommits {
			return summaries, true, nil
		}
	}
	return summaries, false, nil
}

func (s *Syncer) saveCommit(ctx context.Context, src *ent.ChangeSource, d CommitDetail, snap *Snapshot) (bool, error) {
	rec, err := s.DB.ChangeRecord.Query().
		Where(changerecord.SourceIDEQ(src.ID), changerecord.ShaEQ(d.SHA)).
		Only(ctx)
	created := false
	if ent.IsNotFound(err) {
		rec, err = s.DB.ChangeRecord.Create().
			SetSourceID(src.ID).
			SetRepo(src.Repo).
			SetSha(d.SHA).
			SetCommittedAt(d.CommittedAt).
			SetAuthor(d.Author).
			SetTitle(d.Title).
			SetBody(d.Body).
			SetFiles(d.StoredFiles).
			SetFileCount(d.FileCount).
			Save(ctx)
		if err == nil {
			created = true
		} else if ent.IsConstraintError(err) {
			rec, err = s.DB.ChangeRecord.Query().
				Where(changerecord.SourceIDEQ(src.ID), changerecord.ShaEQ(d.SHA)).
				Only(ctx)
		}
		if err != nil {
			return false, err
		}
	} else if err != nil {
		return false, err
	}

	matches := snap.Match(MatchInput{Title: d.Title, Body: d.Body, Files: d.AllFiles})
	if err := s.upsertLinks(ctx, rec, matches); err != nil {
		return false, err
	}
	return created, nil
}

// RelinkRecent 用当前纳管资产快照重算指定时间以来的提交关联（幂等补齐新纳管资产或更新后的 VMID/IP）。
func (s *Syncer) RelinkRecent(ctx context.Context, since time.Time) error {
	now := s.now().UTC()
	snap, err := LoadSnapshot(ctx, s.DB, now)
	if err != nil {
		return err
	}
	records, err := s.DB.ChangeRecord.Query().
		Where(changerecord.CommittedAtGTE(since)).
		Order(ent.Desc(changerecord.FieldCommittedAt)).
		Limit(1000).
		All(ctx)
	if err != nil {
		return err
	}
	for _, rec := range records {
		matches := snap.Match(MatchInput{Title: rec.Title, Body: rec.Body, Files: rec.Files})
		if err := s.upsertLinks(ctx, rec, matches); err != nil {
			return err
		}
	}
	return nil
}

// upsertLinks 幂等写入变更记录与资产的关联：优先用 ON CONFLICT 避免在事务内触发 25P02。
func (s *Syncer) upsertLinks(ctx context.Context, rec *ent.ChangeRecord, matches []AssetMatch) error {
	if len(matches) == 0 {
		return nil
	}
	if s.SQL != nil {
		for _, m := range matches {
			cluesJSON, err := json.Marshal(m.Clues)
			if err != nil {
				return err
			}
			id, err := uuid.NewV7()
			if err != nil {
				return err
			}
			_, err = s.SQL.ExecContext(ctx, `
INSERT INTO change_record_assets (id, change_record_id, asset_id, committed_at, clues)
VALUES ($1, $2, $3, $4, $5::jsonb)
ON CONFLICT (change_record_id, asset_id) DO UPDATE
SET clues = EXCLUDED.clues
WHERE change_record_assets.clues IS DISTINCT FROM EXCLUDED.clues`,
				id, rec.ID, m.AssetID, rec.CommittedAt, string(cluesJSON))
			if err != nil {
				return err
			}
		}
		return nil
	}
	return upsertLinks(ctx, s.DB, rec, matches)
}

func upsertLinks(ctx context.Context, db *ent.Client, rec *ent.ChangeRecord, matches []AssetMatch) error {
	if len(matches) == 0 {
		return nil
	}
	existing, err := db.ChangeRecordAsset.Query().
		Where(changerecordasset.ChangeRecordIDEQ(rec.ID)).
		All(ctx)
	if err != nil {
		return err
	}
	byAsset := make(map[uuid.UUID]*ent.ChangeRecordAsset, len(existing))
	for _, link := range existing {
		byAsset[link.AssetID] = link
	}
	seen := make(map[uuid.UUID]struct{}, len(matches))
	for _, m := range matches {
		if _, dup := seen[m.AssetID]; dup {
			continue
		}
		seen[m.AssetID] = struct{}{}
		if cur := byAsset[m.AssetID]; cur != nil {
			if !slices.Equal(cur.Clues, m.Clues) {
				if err := db.ChangeRecordAsset.UpdateOneID(cur.ID).SetClues(m.Clues).Exec(ctx); err != nil {
					return err
				}
			}
			continue
		}
		_, err := db.ChangeRecordAsset.Create().
			SetChangeRecordID(rec.ID).
			SetAssetID(m.AssetID).
			SetCommittedAt(rec.CommittedAt).
			SetClues(m.Clues).
			Save(ctx)
		if err != nil && !ent.IsConstraintError(err) {
			return err
		}
	}
	return nil
}
