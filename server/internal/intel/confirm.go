package intel

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"entgo.io/ent/dialect/sql"
	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/alert"
	"openxdr/server/ent/event"
	"openxdr/server/ent/incident"
	entintel "openxdr/server/ent/intel"
	"openxdr/server/ent/intelconfirmation"
	"openxdr/server/internal/audit"
)

// DefaultConfirmTTL 人工/AI 确认风险后写入 IOC 的默认有效期（90 天）；返回 0 表示长期有效。
const DefaultConfirmTTL = 90 * 24 * time.Hour

// ConfirmTTL 可被 main 按运行参数覆盖；返回 0 表示长期有效。
var ConfirmTTL = func() time.Duration { return DefaultConfirmTTL }

// ConfirmAIEnabled 控制 AI 判恶意后是否自动写入 IOC；默认关闭，main 按运行参数覆盖。
var ConfirmAIEnabled = func() bool { return false }

// ConfirmOptions 确认风险的写入选项。TTL 为 0 时取 ConfirmTTL()；Severity 为 0 时取 4。
type ConfirmOptions struct {
	Actor    string
	TTL      time.Duration
	Severity int16
}

// ConfirmIncident 把事件里可确认的文件哈希（sha256 与 TLSH 模糊哈希）写入 IOC 库，并记录确认来源。
// 已存在的 IOC：source=="confirmed" 时延长到期并刷新备注；其它来源（manual / feed）未过期不覆盖，只记录确认，
// 已过期的早就不参与匹配，由这次确认接管。
//
// 必须在事务里调用：先锁 IOC 行再记确认，与 revokeIncident 同一顺序，两个事件同时确认、撤销同一个 IOC
// 才不会留下没有确认记录的 IOC 或指向已删 IOC 的确认。调用方负责事务提交后 Reload。
func ConfirmIncident(ctx context.Context, db *ent.Client, incidentID uuid.UUID, opts ConfirmOptions) (int, error) {
	n, _, err := confirmIncident(ctx, db, incidentID, opts)
	return n, err
}

func confirmIncident(ctx context.Context, db *ent.Client, incidentID uuid.UUID, opts ConfirmOptions) (int, bool, error) {
	if db == nil || incidentID == uuid.Nil {
		return 0, false, nil
	}
	actor := opts.Actor
	if actor == "" {
		actor = "api"
	}
	severity := opts.Severity
	if severity == 0 {
		severity = 4
	}
	ttl := opts.TTL
	if ttl == 0 {
		if ConfirmTTL != nil {
			ttl = ConfirmTTL()
		}
	}
	var expires *time.Time
	if ttl > 0 {
		t := time.Now().UTC().Add(ttl)
		expires = &t
	}
	values, err := incidentIOCValues(ctx, db, incidentID)
	if err != nil {
		return 0, false, err
	}
	if len(values) == 0 {
		return 0, false, nil
	}
	count := 0
	changed := false
	for _, v := range values {
		row, err := db.Intel.Query().Where(entintel.KindEQ(entintel.Kind(v.kind)), entintel.ValueEQ(v.value)).
			Where(func(s *sql.Selector) { s.ForUpdate() }).Only(ctx)
		note := fmt.Sprintf("incident=%s; by=%s", incidentID, actor)
		itemChanged := false
		switch {
		case ent.IsNotFound(err):
			row, err = db.Intel.Create().
				SetKind(entintel.Kind(v.kind)).SetValue(v.value).
				SetSource("confirmed").SetSeverity(severity).SetNote(note).
				SetNillableExpiresAt(expires).Save(ctx)
			if err != nil {
				return count, changed, err
			}
			itemChanged = true
		case err != nil:
			return count, changed, err
		case row.Source != "confirmed" && row.ExpiresAt != nil && row.ExpiresAt.Before(time.Now()):
			upd := db.Intel.UpdateOneID(row.ID).SetSource("confirmed").SetSeverity(severity).SetNote(note)
			if expires == nil {
				upd.ClearExpiresAt()
			} else {
				upd.SetExpiresAt(*expires)
			}
			if err := upd.Exec(ctx); err != nil {
				return count, changed, err
			}
			itemChanged = true
		case row.Source == "confirmed":
			upd := db.Intel.UpdateOneID(row.ID)
			needUpdate := row.Note == nil || *row.Note != note
			if needUpdate {
				upd.SetNote(note)
			}
			// 已有长期（nil）不缩短期；其余取较晚到期，不足一分钟的微小顺延不更新（幂等重跑不反复写库/落审计）
			if expires != nil && row.ExpiresAt != nil && expires.After(row.ExpiresAt.Add(time.Minute)) {
				upd.SetExpiresAt(*expires)
				needUpdate = true
			}
			if needUpdate {
				if err := upd.Exec(ctx); err != nil {
					return count, changed, err
				}
				itemChanged = true
			}
		}
		// 已存在（唯一索引 incident_id+intel_id）忽略，重复确认幂等
		exists, err := db.IntelConfirmation.Query().
			Where(intelconfirmation.IncidentIDEQ(incidentID), intelconfirmation.IntelIDEQ(row.ID)).Exist(ctx)
		if err != nil {
			return count, changed, err
		}
		if !exists {
			if _, err := db.IntelConfirmation.Create().
				SetIncidentID(incidentID).SetIntelID(row.ID).SetActor(actor).Save(ctx); err != nil {
				if ent.IsConstraintError(err) {
					exists = true
				} else {
					return count, changed, err
				}
			} else {
				itemChanged = true
			}
		}
		// 幂等重跑不重复落审计：只有 IOC 或确认记录确有变化才记一条
		if itemChanged {
			changed = true
			audit.System(ctx, db, "intel_confirmed", row.ID.String(), fmt.Sprintf("incident=%s; by=%s; %s:%s", incidentID, actor, v.kind, v.value))
		}
		count++
	}
	return count, changed, nil
}

// RevokeIncident 撤销某事件的确认记录；若某个 confirmed IOC 不再被任何事件确认，则删除该 IOC。
// 只删 source=="confirmed" 的，manual / feed 等保留。
func RevokeIncident(ctx context.Context, db *ent.Client, incidentID uuid.UUID) (int, error) {
	revoked, _, err := revokeIncident(ctx, db, incidentID)
	return revoked, err
}

// revokeIncident 返回被删除的 confirmed IOC 数与是否真的删掉了确认记录（调用方据此决定 Reload）。
// 必须在事务里调用，加锁顺序见 confirmIncident。
func revokeIncident(ctx context.Context, db *ent.Client, incidentID uuid.UUID) (int, bool, error) {
	if db == nil || incidentID == uuid.Nil {
		return 0, false, nil
	}
	rows, err := db.IntelConfirmation.Query().Where(intelconfirmation.IncidentIDEQ(incidentID)).All(ctx)
	if err != nil {
		return 0, false, err
	}
	if len(rows) == 0 {
		return 0, false, nil
	}
	ids := make([]uuid.UUID, len(rows))
	for i, c := range rows {
		ids[i] = c.IntelID
	}
	if _, err := db.Intel.Query().Where(entintel.IDIn(ids...)).Order(ent.Asc(entintel.FieldKind, entintel.FieldValue)).
		Where(func(s *sql.Selector) { s.ForUpdate() }).All(ctx); err != nil {
		return 0, false, err
	}
	revoked := 0
	changed := false
	for _, c := range rows {
		if err := db.IntelConfirmation.DeleteOneID(c.ID).Exec(ctx); err != nil && !ent.IsNotFound(err) {
			return revoked, changed, err
		}
		changed = true
		remaining, err := db.IntelConfirmation.Query().Where(intelconfirmation.IntelIDEQ(c.IntelID)).Count(ctx)
		if err != nil {
			return revoked, changed, err
		}
		detail := fmt.Sprintf("incident=%s; confirmation=%s; iocDeleted=false", incidentID, c.ID)
		if remaining == 0 {
			row, err := db.Intel.Get(ctx, c.IntelID)
			if ent.IsNotFound(err) {
				audit.System(ctx, db, "intel_confirmation_revoked", c.IntelID.String(), detail)
				continue
			}
			if err != nil {
				return revoked, changed, err
			}
			if row.Source == "confirmed" {
				if err := db.Intel.DeleteOneID(row.ID).Exec(ctx); err != nil && !ent.IsNotFound(err) {
					return revoked, changed, err
				}
				detail = fmt.Sprintf("incident=%s; confirmation=%s; %s:%s; iocDeleted=true", incidentID, c.ID, row.Kind, row.Value)
				revoked++
			}
		}
		audit.System(ctx, db, "intel_confirmation_revoked", c.IntelID.String(), detail)
	}
	return revoked, changed, nil
}

// ApplyStatus 按事件状态确认或撤销 IOC：
//   - closed：确认风险，把事件中的文件哈希写入 IOC。只给人工结案（控制台、外部工单）用，
//     资产下线、尝试失败、已遏制等自动结案没有人确认过文件恶意，不得传 closed；
//   - false_positive / open / authorized：撤销该事件的确认记录。
//
// 与状态变更同事务调用；返回是否产生了变化，调用方事务提交后负责 Reload。
func ApplyStatus(ctx context.Context, db *ent.Client, incidentID uuid.UUID, status, actor string) (bool, error) {
	if db == nil || incidentID == uuid.Nil {
		return false, nil
	}
	switch status {
	case "closed":
		_, changed, err := confirmIncident(ctx, db, incidentID, ConfirmOptions{Actor: actor})
		return changed, err
	case "false_positive", "open", "authorized":
		_, changed, err := revokeIncident(ctx, db, incidentID)
		return changed, err
	}
	return false, nil
}

// ApplyVerdict 按 AI 当前的研判结论更新 IOC：判恶意且开了 INTEL_CONFIRM_AI_ENABLED 时确认，判良性时撤销。
// 结论落库之后才回调，中间人可能已经结案、别的轮次可能已改判：锁住事件后按当时的状态与结论决定，不用回调带来的旧结论。
// 人已按误报或授权活动结案的不再确认，人已确认风险（closed）的不因 AI 判良性撤销。返回是否需要 Reload。
func ApplyVerdict(ctx context.Context, db *ent.Client, incidentID uuid.UUID) (bool, error) {
	tx, err := db.Tx(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	inc, err := tx.Incident.Query().Where(incident.IDEQ(incidentID)).Where(func(s *sql.Selector) { s.ForUpdate() }).Only(ctx)
	if ent.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	changed := false
	switch verdict := VerdictOf(inc.AiVerdict); {
	case verdict == "malicious" && ConfirmAIEnabled() && inc.Status != "false_positive" && inc.Status != "authorized":
		_, changed, err = confirmIncident(ctx, tx.Client(), incidentID, ConfirmOptions{Actor: "ai"})
	case verdict == "benign" && inc.Status != "closed":
		_, changed, err = revokeIncident(ctx, tx.Client(), incidentID)
	}
	if err != nil {
		return false, err
	}
	return changed, tx.Commit()
}

// VerdictOf 解析研判结论里的 verdict 字段，解析不了返回空串。
func VerdictOf(raw json.RawMessage) string {
	var v struct {
		Verdict string `json:"verdict"`
	}
	if json.Unmarshal(raw, &v) != nil {
		return ""
	}
	return v.Verdict
}

// VerdictMalicious 研判结论是否为 malicious。
func VerdictMalicious(raw json.RawMessage) bool { return VerdictOf(raw) == "malicious" }

type iocValue struct{ kind, value string }

// incidentIOCValues 从事件告警所引用事件里收集可写入 IOC 的文件哈希（SHA-256 与 TLSH）：
//   - 只取顶层 file 对象，不取 process.file：进程映像多是 bash / curl / systemctl 等系统工具，
//     按事件确认会把它们变成全网高危 IOC；
//   - 只收新建/修改的文件活动事件（1001，activity 1/3）与 AV 引擎明确判恶意的文件（source=av、av.verdict=malicious）；
//   - 排除系统目录与包管理器拥有的路径，以及各主机内容相同的用户配置；没有路径的哈希无从判断归属，也不收；
//   - 排除空文件：到处都有，内容也说明不了什么。
//
// 结果按类型与值排序，各处加锁顺序一致。
func incidentIOCValues(ctx context.Context, db *ent.Client, incidentID uuid.UUID) ([]iocValue, error) {
	alerts, err := db.Alert.Query().
		Where(alert.IncidentIDEQ(incidentID), alert.EventIDNotNil()).
		All(ctx)
	if err != nil {
		return nil, err
	}
	if len(alerts) == 0 {
		return nil, nil
	}
	ids := make([]uuid.UUID, 0, len(alerts))
	var minTs, maxTs time.Time
	for _, a := range alerts {
		if a.EventID != nil {
			ids = append(ids, *a.EventID)
		}
		if minTs.IsZero() || a.Ts.Before(minTs) {
			minTs = a.Ts
		}
		if maxTs.IsZero() || a.Ts.After(maxTs) {
			maxTs = a.Ts
		}
	}
	// 事件是按天分区表，带 ts 范围减少扫描
	events, err := db.Event.Query().
		Where(event.IDIn(ids...), event.TsGTE(minTs.Add(-time.Hour)), event.TsLTE(maxTs.Add(time.Hour))).
		All(ctx)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []iocValue
	add := func(kind, value string) {
		if value == "" {
			return
		}
		key := kind + ":" + value
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, iocValue{kind, value})
	}
	for _, ev := range events {
		var doc struct {
			ActivityID int `json:"activity_id"`
			File       struct {
				Path   string `json:"path"`
				SHA256 string `json:"sha256"`
				TLSH   string `json:"tlsh"`
			} `json:"file"`
			AV struct {
				Verdict string `json:"verdict"`
			} `json:"av"`
		}
		if json.Unmarshal(ev.Raw, &doc) != nil {
			continue
		}
		if !confirmableFile(ev.Source, ev.ClassUID, doc.ActivityID, doc.AV.Verdict) {
			continue
		}
		if doc.File.Path == "" || systemOwnedPath(doc.File.Path) || sharedUserConfig(doc.File.Path) {
			continue
		}
		if h := normalizeHash(doc.File.SHA256); h != "" && h != emptyFileSHA256 {
			add("hash", h)
		}
		if t, err := NormalizeTLSH(doc.File.TLSH); err == nil {
			add("fuzzy", t)
		}
	}
	slices.SortFunc(out, func(a, b iocValue) int {
		return cmp.Or(strings.Compare(a.kind, b.kind), strings.Compare(a.value, b.value))
	})
	return out, nil
}

const emptyFileSHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// confirmableFile 事件里的文件是否属于「投放/修改的文件」或「明确判恶意的文件」：
// 文件活动（1001）只认 Create(1)/Update(3)；AV 只认 malicious；进程事件等其它事件不确认其文件。
func confirmableFile(source string, classUID, activityID int, avVerdict string) bool {
	if source == "av" {
		return avVerdict == "malicious"
	}
	return classUID == 1001 && (activityID == 1 || activityID == 3)
}

// systemPathPrefixes 系统或包管理器拥有的路径前缀（统一小写、/ 分隔）。这些路径下的文件
// 被确认成 IOC 后一旦命中，会在全网所有运行同一程序的主机上被隔离，误伤面太大。
var systemPathPrefixes = []string{
	"/bin/", "/sbin/", "/usr/", "/lib/", "/lib32/", "/lib64/", "/libx32/",
	"/etc/", "/boot/", "/opt/", "/snap/", "/nix/store/",
	"/var/lib/dpkg/", "/var/lib/rpm/", "/var/lib/apt/", "/var/cache/apt/",
	"/var/cache/dnf/", "/var/cache/yum/", "/var/cache/apk/",
	"c:/windows/", "c:/program files/", "c:/program files (x86)/",
}

// systemOwnedPath 路径是否落在系统或包管理器目录下；路径为空按不属于处理（调用方已要求非空）。
func systemOwnedPath(path string) bool {
	p := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(path), "\\", "/"))
	for _, prefix := range systemPathPrefixes {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

// sharedUserConfigs 家目录里由系统模板生成或统一下发的配置：默认内容各主机、各用户都一样，
// 稍改几行 TLSH 仍在阈值内，写成 IOC 会让正常账号到处命中
var sharedUserConfigs = []string{
	".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile",
	".zshrc", ".zprofile", ".zshenv", ".zlogin", ".cshrc", ".tcshrc", ".kshrc",
	"authorized_keys", "authorized_keys2", "known_hosts",
}

func sharedUserConfig(path string) bool {
	p := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(path), "\\", "/"))
	return slices.Contains(sharedUserConfigs, p[strings.LastIndex(p, "/")+1:])
}

func normalizeHash(raw string) string {
	v := normalizeHex(raw, 64)
	return v
}

// normalizeHex 精确 64 位 sha256 才收；其余返回空。
func normalizeHex(raw string, length int) string {
	if len(raw) != length || !isHexString(lowerASCII(raw)) {
		return ""
	}
	return lowerASCII(raw)
}

func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// ErrIncidentNotConfirmed 仅用于测试断言。
var ErrIncidentNotConfirmed = errors.New("事件没有可确认的 IOC")
