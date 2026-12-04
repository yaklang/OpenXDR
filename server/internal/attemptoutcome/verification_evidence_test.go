package attemptoutcome

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"openxdr/server/ent"
)

func TestSubjectSummaryClosureEvidence(t *testing.T) {
	from := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	base := Verification{Applicable: true, AllAuthFailureRules: true, Outcome: OutcomeUnsuccessful,
		WindowFrom: from, WindowTo: from.Add(8 * time.Hour), FirstFailure: from.Add(time.Hour), LastFailure: from.Add(2 * time.Hour),
		TotalFailures: 5, SourceIPs: []string{"192.0.2.7"}, Accounts: []string{"operator"}, QuietWindow: 6 * time.Hour, QuietDuration: 6 * time.Hour}
	t.Run("静默刚满阈值", func(t *testing.T) {
		got := base.SubjectSummary()
		want := map[string]any{"outcome": OutcomeUnsuccessful, "window_from": base.WindowFrom, "window_to": base.WindowTo, "first_failure": base.FirstFailure, "last_failure": base.LastFailure,
			"total_failures": 5, "source_ips": base.SourceIPs, "accounts": base.Accounts, "ready_to_close": true, "quiet_hours_min": 6.0}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("核验摘要 %+v，期望 %+v", got, want)
		}
	})
	for _, tc := range []struct {
		name, key string
		evidence  any
		apply     func(*Verification)
	}{
		{"成功认证", "successes", []SuccessHit{{Account: "operator"}}, func(v *Verification) { v.Successes = []SuccessHit{{Account: "operator"}} }},
		{"已登记来源", "internal_or_registered_sources", []SourceAttribution{{Kind: "private_ip"}}, func(v *Verification) { v.InternalSources = []SourceAttribution{{Kind: "private_ip"}} }},
		{"其他告警", "other_alerts", []OtherAlertHit{{RuleID: "inventory"}}, func(v *Verification) { v.OtherAlerts = []OtherAlertHit{{RuleID: "inventory"}} }},
		{"缺失证据", "incomplete_reasons", []string{"日志中断"}, func(v *Verification) { v.IncompleteReasons = []string{"日志中断"} }},
		{"静默不足", "", nil, func(v *Verification) { v.QuietDuration -= time.Nanosecond }},
		{"含其他规则", "", nil, func(v *Verification) { v.AllAuthFailureRules = false }},
		{"来源待核验", "", nil, func(v *Verification) { v.Outcome = OutcomeIncomplete }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := base
			tc.apply(&v)
			got := v.SubjectSummary()
			if got["ready_to_close"] != false {
				t.Fatal("存在阻断条件却允许结案")
			}
			if tc.key != "" && !reflect.DeepEqual(got[tc.key], tc.evidence) {
				t.Fatalf("缺少原始证据 %s：%v", tc.key, got)
			}
		})
	}
	for _, tc := range []struct {
		name string
		v    *Verification
	}{
		{"无核验结果", nil}, {"核验不适用", &Verification{SourceIPs: base.SourceIPs}}, {"缺少来源", &Verification{Applicable: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.v.SubjectSummary(); got != nil {
				t.Fatalf("预期无摘要，实际 %+v", got)
			}
		})
	}
}

func TestVerifyQueryFailures(t *testing.T) {
	dbErr := errors.New("读取事件失败")
	for _, tc := range []struct {
		name                     string
		queryErr                 error
		cancelParent, incomplete bool
	}{
		{"查询期限", fmt.Errorf("读取: %w", context.DeadlineExceeded), false, true},
		{"数据库取消", fmt.Errorf("查询: %w", &pgconn.PgError{Code: "57014"}), false, true},
		{"数据库超时文本", errors.New("remote: STATEMENT TIMEOUT"), false, true},
		{"其他数据库状态", &pgconn.PgError{Code: "08006"}, false, false},
		{"普通错误", dbErr, false, false}, {"调用方取消期间超时", context.DeadlineExceeded, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			client := ent.NewClient()
			client.Alert.Intercept(ent.InterceptFunc(func(ent.Querier) ent.Querier {
				return ent.QuerierFunc(func(context.Context, ent.Query) (ent.Value, error) {
					if tc.cancelParent {
						cancel()
					}
					return nil, tc.queryErr
				})
			}))
			got, err := Verify(ctx, client, nil, uuid.New(), Options{QuietWindow: 2 * time.Hour})
			if !tc.incomplete {
				if got != nil || !errors.Is(err, tc.queryErr) {
					t.Fatalf("错误未传播：%+v, %v", got, err)
				}
				return
			}
			if err != nil || got == nil || got.Outcome != OutcomeIncomplete || !got.Applicable || got.QuietWindow != 2*time.Hour || got.ReadyToClose() || len(got.IncompleteReasons) != 1 || !strings.Contains(got.IncompleteReasons[0], "超时") {
				t.Fatalf("超时核验处理错误：%+v, %v", got, err)
			}
		})
	}
}

func TestTriageEvidenceSampleLimits(t *testing.T) {
	host := uuid.New()
	v := Verification{Applicable: true, Outcome: OutcomeSucceeded, SourceIPs: []string{"192.0.2.3"}, IncompleteReasons: []string{"日志延迟", "资产失联"},
		InternalSources: []SourceAttribution{{SrcIP: "192.0.2.3", Kind: "registered", Detail: "资产记录"}}}
	for i := 1; i <= 12; i++ {
		v.Successes = append(v.Successes, SuccessHit{Account: fmt.Sprintf("user-%02d", i), AssetID: host, Via: "syslog"})
	}
	for i := 1; i <= 11; i++ {
		v.OtherAlerts = append(v.OtherAlerts, OtherAlertHit{RuleID: fmt.Sprintf("alert-%02d", i)})
	}
	out := v.RenderTriageEvidence()
	for _, want := range []string{"被试账号：（未记录）", host.String(), "user-10", "其余 2 条成功认证已省略", "资产记录（registered）", "alert-08", "其余 3 条关联告警已省略", "日志延迟；资产失联"} {
		if !strings.Contains(out, want) {
			t.Errorf("研判证据缺少 %q", want)
		}
	}
	if strings.Contains(out, "user-11") || strings.Contains(out, "alert-09") {
		t.Error("研判证据超出样本上限")
	}
}

func TestCollectorAuthHealthEvidence(t *testing.T) {
	now := time.Date(2026, 1, 1, 1, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name, data string
		reasons    []string
	}{
		{"兼容无快照资产", "", nil}, {"损坏快照", "{bad", []string{"格式异常"}},
		{"新鲜度恰好到界", `{"receivedAt":"2026-01-01T00:45:00Z","capabilities":{"auth":{"state":"available"}}}`, nil},
		{"非认证能力降级", `{"capabilities":{"dns":{"state":"degraded"}}}`, nil},
		{"禁用采集", `{"capabilities":{"auth":{"state":"disabled"}}}`, []string{"disabled"}},
		{"采集不可用", `{"capabilities":{"auth":{"state":"unavailable"}}}`, []string{"unavailable"}},
		{"多个缺口全部保留", `{"receivedAt":"2026-01-01T00:44:59Z","writeBlocked":true,"capabilities":{"auth":{"state":"degraded"}}}`, []string{"已过期", "写入受阻", "degraded"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reasons []string
			checkAgentAuthHealth(&ent.Asset{Hostname: "host", CollectorHealth: []byte(tc.data)}, now, func(s string) { reasons = append(reasons, s) })
			if len(reasons) != len(tc.reasons) {
				t.Fatalf("核验缺口：%v", reasons)
			}
			for _, want := range tc.reasons {
				if !strings.Contains(strings.Join(reasons, "\n"), want) {
					t.Errorf("缺少原因 %s：%v", want, reasons)
				}
			}
		})
	}
}
