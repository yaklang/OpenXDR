//go:build integration

package eventarchive_test

import (
	"errors"
	"strings"
	"testing"

	"openxdr/server/internal/eventarchive"
)

// 同一个事件 ID 下字段变化时，对拍须指出差异并保留未验证状态。
func TestVerifyEventFieldDrift(t *testing.T) {
	for _, tc := range []struct{ name, update, field, diagnostic string }{
		{"时间偏移", "ts = ts + interval '1 microsecond'", "ts", "冷块"},
		{"资产关联丢失", "asset_id = NULL", "asset_id", "events NULL"},
		{"进程标识丢失", "process_guid = NULL", "process_guid", "events NULL"},
		{"父进程变化", "parent_process_guid = process_guid", "parent_process_guid", "events "},
		{"用户名丢失", "username = NULL", "username", "events NULL"},
		{"空连接元组", "conn_tuple = ''", "conn_tuple", "冷块 10.0.0.1"},
		{"短原文", "raw = '{}'::jsonb", "raw", "events {}"},
		{"超长原文", "raw = jsonb_build_object('msg',repeat('x',240)||'hidden-tail')", "raw", "字节)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, client, db := open(t)
			f := seedLocate(t, ctx, client)
			run := locateShadow(t, ctx, db, f.day)
			if _, err := db.ExecContext(ctx, "UPDATE events SET "+tc.update+" WHERE id=$1", f.full); err != nil {
				t.Fatal(err)
			}
			err := eventarchive.Verify(ctx, db, run)
			if err == nil || errors.Is(err, eventarchive.ErrCandidatesChanged) || !strings.Contains(err.Error(), f.full.String()+" 的 "+tc.field+" 不一致") || !strings.Contains(err.Error(), tc.diagnostic) || strings.Contains(err.Error(), "hidden-tail") {
				t.Fatalf("对拍诊断：%v", err)
			}
			if state, err := eventarchive.LoadRun(ctx, db, run); err != nil || state.Status == eventarchive.StatusVerified {
				t.Fatalf("对拍失败后状态 %q：%v", state.Status, err)
			}
		})
	}
}

func TestVerifyArchiveMetadata(t *testing.T) {
	for _, tc := range []struct{ name, query, want string }{
		{"构建已失败", "UPDATE event_archive_runs SET status='failed',error='fixture' WHERE id=$1", "状态是 failed（fixture）"},
		{"丢失归档类别", "UPDATE event_archive_runs SET classes='{}' WHERE id=$1", "没有类别口径"},
		{"块数账目不符", "UPDATE event_archive_runs SET chunks=chunks+1 WHERE id=$1", "计数与冷块不符"},
		{"事件数账目不符", "UPDATE event_archive_runs SET archived=archived+1 WHERE id=$1", "计数与冷块不符"},
		{"摘要长度错误", "UPDATE event_archive_chunks SET plain_sha256=decode('11','hex') WHERE run_id=$1", "plain_sha256 长度 1"},
		{"载荷长度错误", "UPDATE event_archive_chunks SET payload_len=payload_len+1 WHERE run_id=$1", "payload_len"},
		{"块日期错误", "UPDATE event_archive_chunks SET day=day+1 WHERE run_id=$1", "不在 day="},
		{"块类别错误", "UPDATE event_archive_chunks SET class_uid=999 WHERE run_id=$1", "与块上的 999/"},
		{"块来源错误", "UPDATE event_archive_chunks SET source='fixture' WHERE run_id=$1", "/fixture 不符"},
		{"首事件时间错误", "UPDATE event_archive_chunks SET first_ts=first_ts-interval '1 second' WHERE run_id=$1", "first_ts 记"},
		{"末事件时间错误", "UPDATE event_archive_chunks SET last_ts=last_ts+interval '1 second' WHERE run_id=$1", "last_ts 记"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, client, db := open(t)
			f := seedLocate(t, ctx, client)
			run := locateShadow(t, ctx, db, f.day)
			if _, err := db.ExecContext(ctx, tc.query, run); err != nil {
				t.Fatal(err)
			}
			err := eventarchive.Verify(ctx, db, run)
			if err == nil || !strings.Contains(err.Error(), tc.want) || errors.Is(err, eventarchive.ErrCandidatesChanged) {
				t.Fatalf("坏元数据诊断：%v，期望 %q", err, tc.want)
			}
			if state, err := eventarchive.LoadRun(ctx, db, run); err != nil || state.Status == eventarchive.StatusVerified {
				t.Fatalf("坏元数据获得验证状态 %s：%v", state.Status, err)
			}
		})
	}
}
