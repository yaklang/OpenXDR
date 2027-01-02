package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"openxdr/server/ent"
	"openxdr/server/ent/alert"
	"openxdr/server/ent/command"
	"openxdr/server/ent/containment"
	"openxdr/server/ent/incident"
	"openxdr/server/ent/question"
	"openxdr/server/ent/setting"
	"openxdr/server/internal/cluster"
	"openxdr/server/internal/commandgate"
	responsecontainment "openxdr/server/internal/containment"
	"openxdr/server/internal/questions"
	"openxdr/server/internal/review"
)

const (
	dailyKey      = "notify.daily"
	dailyHour     = 9
	maxNotes      = 200
	dailyLines    = 5
	autoRuleTitle = "常设规矩已自动执行"
)

type daily struct {
	At             time.Time
	Listed         []string
	Notes          []Text
	Overflow       int
	ActionOverflow int
	Health         sendState
}

// Later 任意节点都可追加。只保留摘要，任务错误和执行结果原文留在控制台。
func (h *Webhook) Later(ctx context.Context, title, body, path string) error {
	t, err := h.Settings.Current(ctx)
	if err != nil || t.URL == "" {
		return err
	}
	note, _ := json.Marshal(Text{Title: shortLine(title, 32), Body: shortLine(body, 64), Link: path})
	_, err = h.Settings.SQL.ExecContext(ctx, `INSERT INTO settings(id,value,updated_at)
        VALUES($1,jsonb_build_object('Notes',jsonb_build_array($2::jsonb)),now())
        ON CONFLICT(id) DO UPDATE SET updated_at=now(),value=settings.value ||
        CASE WHEN jsonb_array_length(COALESCE(settings.value->'Notes','[]')) >= $3
            THEN jsonb_build_object('Overflow',COALESCE((settings.value->>'Overflow')::int,0)+1,
                'ActionOverflow',COALESCE((settings.value->>'ActionOverflow')::int,0)+$4::boolean::int)
            ELSE jsonb_build_object('Notes',COALESCE(settings.value->'Notes','[]') || (excluded.value->'Notes')) END`, dailyKey, note, maxNotes, title != autoRuleTitle)
	return err
}

// 与即时扫描共享单活租约，独立计时，慢请求和失败积压不会挡住另一档。
func (n *Notifier) runDaily(ctx context.Context) {
	ticker := time.NewTicker(n.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := n.dailyDigest(ctx, time.Now()); err != nil && ctx.Err() == nil {
				slog.Error("日报发送失败，下轮重试", "err", err)
			}
		}
	}
}

func (n *Notifier) dailyDigest(ctx context.Context, now time.Time) error {
	if n.DisplayTZ != nil {
		now = now.In(n.DisplayTZ)
	}
	slot := time.Date(now.Year(), now.Month(), now.Day(), dailyHour, 0, 0, 0, now.Location())
	if now.Before(slot) {
		slot = slot.AddDate(0, 0, -1)
	}
	db := n.Settings.SQL
	// 只取到期标志，避免每轮加载全部编号。首次启用等到当地 9 点。
	var due bool
	err := db.QueryRowContext(ctx, `SELECT COALESCE(
        (SELECT COALESCE((value->>'At')::timestamptz < $2, (value#>>'{Health,consecutiveFailures}')::int>0 OR $3)
         FROM settings WHERE id=$1), $3)`, dailyKey, slot, now.Hour() >= dailyHour).Scan(&due)
	if err != nil || !due {
		return err
	}
	return cluster.WithLock(ctx, db, dailyKey, func() error {
		target, err := n.Settings.Current(ctx)
		if err != nil || target.URL == "" {
			return err
		}
		var prev daily
		row, err := n.DB.Setting.Get(ctx, dailyKey)
		if err == nil {
			if err = json.Unmarshal(row.Value, &prev); err != nil {
				return err
			}
		} else if !ent.IsNotFound(err) {
			return err
		}
		if !prev.At.Before(slot) {
			return nil
		}
		if prev.At.IsZero() {
			if _, err = n.DB.Setting.Delete().Where(setting.IDIn("notify-severe-benign", "notify-questions", "notify.bursts")).Exec(ctx); err != nil {
				return err
			}
		}
		msg, listed, err := n.dailyMessage(ctx, target, prev, now)
		if err == nil {
			err = sendWithKey(ctx, n.Client, target.URL, target.Format, payload(target.Format, msg, msg.Body), "daily-"+slot.Format(time.DateOnly))
		}
		prev.Health.record(now, err)
		if err != nil {
			state, _ := json.Marshal(prev.Health)
			_, saveErr := db.ExecContext(ctx, `INSERT INTO settings(id,value,updated_at) VALUES($1,jsonb_build_object('Health',$2::jsonb),now())
                ON CONFLICT(id) DO UPDATE SET value=settings.value || excluded.value,updated_at=now()`, dailyKey, state)
			if saveErr != nil {
				slog.Error("记录日报失败状态出错", "err", saveErr)
			}
			return err
		}
		// 仅确认发送前读到的前缀和溢出数。发送期间 Later 追加的留到明天。
		ack, _ := json.Marshal(daily{At: slot, Listed: listed, Notes: []Text{}, Health: prev.Health})
		_, err = db.ExecContext(ctx, `INSERT INTO settings(id,value,updated_at) VALUES($1,$2::jsonb,now())
            ON CONFLICT(id) DO UPDATE SET updated_at=now(),value=excluded.value || jsonb_build_object(
            'Notes',COALESCE((SELECT jsonb_agg(note ORDER BY pos) FROM jsonb_array_elements(settings.value->'Notes') WITH ORDINALITY AS a(note,pos) WHERE pos>$3),'[]'),
            'Overflow',COALESCE((settings.value->>'Overflow')::int,0)-$4,
            'ActionOverflow',COALESCE((settings.value->>'ActionOverflow')::int,0)-$5)`, dailyKey, ack, len(prev.Notes), prev.Overflow, prev.ActionOverflow)
		return err
	})
}

func (n *Notifier) dailyMessage(ctx context.Context, t Target, prev daily, now time.Time) (Text, []string, error) {
	q := n.DB.Incident.Query().Where(review.Needed(), incident.Not(review.DecoyOnly()), incident.NotifiedAtNotNil())
	if t.MinSeverity > 0 {
		q.Where(incident.HasAlertsWith(alert.SeverityGTE(t.MinSeverity)))
	}
	rows, err := q.Order(ent.Asc(incident.FieldCreatedAt, incident.FieldID)).
		Select(incident.FieldID, incident.FieldTitle, incident.FieldWork, incident.FieldCreatedAt).All(ctx)
	if err != nil {
		return Text{}, nil, err
	}
	qs, err := n.DB.Question.Query().Where(question.StatusEQ("open")).
		Select(question.FieldID, question.FieldKind, question.FieldSubjectKind, question.FieldSubject, question.FieldRenewalItems).
		Order(ent.Asc(question.FieldCreatedAt, question.FieldID)).All(ctx)
	if err != nil {
		return Text{}, nil, err
	}
	pending, err := n.DB.Containment.Query().Where(containment.StateEQ(containment.StateProposed), containment.SignalNEQ(responsecontainment.SignalAIReview), containment.ExpiresAtGT(now)).Count(ctx)
	if err != nil {
		return Text{}, nil, err
	}
	expired, blocked := 0, 0
	if !prev.At.IsZero() {
		// 补发按实际成功时刻划窗。审批超时写入 ended_at，人工驳回另有 decided_by。
		since := prev.At
		if prev.Health.LastSuccessAt != nil {
			since = *prev.Health.LastSuccessAt
		}
		expired, err = n.DB.Containment.Query().Where(containment.StateEQ(containment.StateDeclined), containment.DecidedByIsNil(),
			containment.EndedAtGT(since), containment.EndedAtLTE(now)).Count(ctx)
		if err != nil {
			return Text{}, nil, err
		}
		// AI 审批的封锁不逐条通知，在这里报个数：按 WAF 或网关报成功的时刻算，后来解除的也算
		addresses, err := n.DB.Command.Query().Where(command.KindIn(responsecontainment.KindBlockAddress, "block_network"), command.IssuedByEQ(commandgate.ReviewerActor),
			command.StatusEQ("succeeded"), command.CompletedAtGT(since), command.CompletedAtLTE(now)).Unique(true).Select(command.FieldTarget).Strings(ctx)
		if err != nil {
			return Text{}, nil, err
		}
		blocked = len(addresses)
	}

	seen := make(map[string]bool, len(prev.Listed))
	for _, id := range prev.Listed {
		seen[id] = true
	}
	listed := make([]string, 0, len(rows)+len(qs))
	var events, asks, notes []string
	details := map[string]string{}
	// 即时通知不等于处理完成。首次进入待复核集合的事件都提醒一次。
	for _, r := range rows {
		key := "i:" + r.ID.String()
		listed = append(listed, key)
		if prev.At.IsZero() || seen[key] {
			continue
		}
		title := r.ID.String()[:8]
		if r.Title != nil {
			title = *r.Title
		}
		if r.Work != nil && strings.HasPrefix(r.Work.Reason, review.HandoffPrefix) {
			details[title] = "：" + strings.TrimPrefix(r.Work.Reason, review.HandoffPrefix)
		} else if r.Work != nil && r.Work.Owner == "human" && now.Sub(r.CreatedAt) > 72*time.Hour {
			details[title] = "（超过 3 天）"
		}
		events = append(events, title)
	}
	renewalBatches, renewalFacts := 0, 0
	for _, q := range qs {
		key := "q:" + q.ID.String()
		listed = append(listed, key)
		if prev.At.IsZero() || seen[key] {
			continue
		}
		if q.SubjectKind == "renewal" || q.SubjectKind == "fact" {
			renewalBatches++
			renewalFacts += questions.RenewalPendingCount(q)
			continue
		}
		asks = append(asks, questions.Ref(q.ID)+" "+questions.KindNames[q.Kind]+"｜"+questions.Label(q.SubjectKind, q.Subject, nil))
	}
	if renewalBatches > 0 {
		asks = append(asks, questions.RenewalSummaryLine(renewalBatches, renewalFacts))
	}
	needsAction := len(events)+len(asks) > 0 || pending > 0 || prev.ActionOverflow > 0
	for _, note := range prev.Notes {
		if note.Title != autoRuleTitle {
			needsAction = true
		}
		notes = append(notes, note.Title+" "+note.Body)
	}
	var b strings.Builder
	action := "不用动手"
	if needsAction {
		action = "需要你动手"
	}
	fmt.Fprintf(&b, "今天%s｜OpenXDR 日报 %s", action, now.Format("01-02"))
	if prev.At.IsZero() {
		fmt.Fprintf(&b, "｜运维消息 %d 条｜", len(notes)+prev.Overflow)
	} else if len(events)+len(asks)+len(notes)+prev.Overflow == 0 {
		b.WriteString("｜无新增｜")
	} else {
		dailySection(&b, "新增待复核", events, details, 0)
		dailySection(&b, "新增待答", asks, nil, 0)
		dailySection(&b, "运维消息", notes, nil, prev.Overflow)
		if t.LinkBase != "" {
			if len(events) > 0 {
				b.WriteString("\n" + t.LinkBase + "/incidents?status=review")
			}
			if len(asks) > 0 {
				b.WriteString("\n" + t.LinkBase + "/control?tab=questions")
			}
			if len(notes) > 0 && prev.Notes[0].Link != "" {
				b.WriteString("\n" + t.LinkBase + prev.Notes[0].Link)
			}
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "待复核 %d 起，待答 %d 个，处置提议待批 %d 个", len(rows), len(qs), pending)
	if !prev.At.IsZero() {
		fmt.Fprintf(&b, "，上次日报以来过期 %d 个", expired)
	}
	if blocked > 0 {
		fmt.Fprintf(&b, "；AI 封锁了 %d 个地址", blocked)
	}
	return Text{Title: "OpenXDR 日报", Body: b.String()}, listed, nil
}

// 事件标题为「规则 @ 主机」。按完整标题合并后再截短，避免误并同前缀的主机。
func dailySection(b *strings.Builder, name string, lines []string, details map[string]string, overflow int) {
	if len(lines)+overflow == 0 {
		return
	}
	fmt.Fprintf(b, "\n%s %d", name, len(lines)+overflow)
	counts := make(map[string]int)
	var order []string
	for _, line := range lines {
		if counts[line] == 0 {
			order = append(order, line)
		}
		counts[line]++
	}
	left := len(lines) + overflow
	for _, line := range order[:min(len(order), dailyLines)] {
		label := shortLine(line, 32)
		if details != nil {
			if rule, host, ok := strings.Cut(line, " @ "); ok {
				label = shortLine(rule, 32) + " @ " + host
			}
			label = strings.Join(strings.Fields(label+details[line]), " ")
		}
		fmt.Fprintf(b, "\n· %s", label)
		if counts[line] > 1 {
			fmt.Fprintf(b, " ×%d", counts[line])
		}
		left -= counts[line]
	}
	if left > 0 {
		fmt.Fprintf(b, "\n另有 %d 条", left)
	}
}

func shortLine(s string, limit int) string {
	r := []rune(strings.Join(strings.Fields(s), " "))
	if len(r) > limit {
		return string(r[:limit-1]) + "…"
	}
	return string(r)
}
