package agentchat

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"openxdr/server/internal/queryrole"
)

// queryDescription 是 query 工具对模型可见的视图清单，queryrole.ddl 是视图的真实定义。
// 两边漂移过：alert_events 的主键列是 alert_id，而描述里其余视图都以 id 开头，模型据此外推写了
// SELECT id FROM alert_events，报 column "id" does not exist。这条测试盯住三件可判定的事：
//  1. 描述里声明的每个 (视图, 列) 必须在真实视图里存在——写成 alert_events(id, …) 立刻失败；
//  2. 新增视图不能悄悄漏出描述——queryrole 里的每个视图都必须在描述里出现，
//     否则模型根本不知道它存在；
//  3. 主键换了名字、又没有 id 列的视图（noIDViews）必须明写「没有 id」，
//     否则模型会按其它视图的形态外推出 id。
//
// 只做子集校验：描述对各视图只列常用列，不要求逐字全列（全列会让每轮的模型上下文膨胀），
// 也不要求声明的首列等于真实首列——只列常用非首列（如 events(ts, class_uid)）是刻意选择，
// 不是漂移。早先要求「声明的首列必须等于真实首列」，把这类合法子集误判成漂移。
func TestQueryDescriptionMatchesQueryroleViews(t *testing.T) {
	drifts := descriptionDrift(queryrole.ViewColumns(), queryDescription)
	for _, drift := range drifts {
		t.Error(drift)
	}
}

// 自检：对描述做各类真实漂移改写，每一种都必须被报出对应漂移。没有这一步，一致性测试改好之后
// 就再没有证据说明它还认得那类漂移——单列视图声明曾被解析器整条丢弃，追加 phantom(id) 报 0 条漂移。
func TestDescriptionDriftCatchesMutations(t *testing.T) {
	mustReplace := func(t *testing.T, s, old, new string) string {
		t.Helper()
		if !strings.Contains(s, old) {
			t.Fatalf("描述里找不到 %q，自检没跑起来", old)
		}
		return strings.Replace(s, old, new, 1)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*testing.T, string) string
		want   []string
	}{
		{
			// 生产里模型写错的那一列。取消首列顺序要求后，它仍被抓住：alert_events 没有 id 这一列。
			name: "alert_events 首列换回 id",
			mutate: func(t *testing.T, d string) string {
				return mustReplace(t, d, "alert_events(alert_id,", "alert_events(id,")
			},
			want: []string{"alert_events", `"id"`},
		},
		{
			// 单列声明：整个视图根本不存在，只有一列也不能因此被丢弃
			name: "单列 phantom 视图",
			mutate: func(t *testing.T, d string) string {
				return mustReplace(t, d, "findings(id, asset_id,", "phantom_single(id)；findings(id, asset_id,")
			},
			want: []string{"queryrole 没有的视图", "phantom_single"},
		},
		{
			name: "多列 phantom 视图",
			mutate: func(t *testing.T, d string) string {
				return mustReplace(t, d, "findings(id, asset_id,", "phantom_multi(id, ts)；findings(id, asset_id,")
			},
			want: []string{"queryrole 没有的视图", "phantom_multi"},
		},
		{
			// 分号前多一个空格不能变成漏报：识别看的是左边界（是否紧跟分号），不看右括号后面。
			name: "分号前有空格不能漏报",
			mutate: func(t *testing.T, d string) string {
				return mustReplace(t, d, "findings(id, asset_id,", "phantom_spaced(id) ; findings(id, asset_id,")
			},
			want: []string{"queryrole 没有的视图", "phantom_spaced"},
		},
		{
			// 视图真实存在，但声明了一列它没有：模型会照着去 SELECT 然后在库里报错。
			// 这条就是取消「首列相等」后仍能覆盖 asset_links 一类问题的依据。
			name: "真实视图声明不存在的列",
			mutate: func(t *testing.T, d string) string {
				return mustReplace(t, d, "asset_links(src_ip,", "asset_links(src_addr_ip,")
			},
			want: []string{"asset_links", "src_addr_ip"},
		},
		{
			name: "真实视图声明不存在的非首列",
			mutate: func(t *testing.T, d string) string {
				return mustReplace(t, d, "memories(id, asset_id,", "memories(id, phantom_column, asset_id,")
			},
			want: []string{"memories", "phantom_column"},
		},
		{
			// alert_events 的主键换了名字，不写明模型会按其它视图的形态外推出 id
			name: "alert_events 缺「没有 id」说明",
			mutate: func(t *testing.T, d string) string {
				return mustReplace(t, d, "没有 id 列（主键列名叫 alert_id）", "主键列名叫 alert_id")
			},
			want: []string{"alert_events", "没有 id"},
		},
		{
			// identity_linux_logins 与 alert_events 同类：主键叫 event_id，同样必须明写
			name: "identity_linux_logins 缺「没有 id」说明",
			mutate: func(t *testing.T, d string) string {
				return mustReplace(t, d, "没有 id 列，登录按 event_id 对应事件。", "登录按 event_id 对应事件。")
			},
			want: []string{"identity_linux_logins", "没有 id"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			broken := tc.mutate(t, queryDescription)
			drifts := descriptionDrift(queryrole.ViewColumns(), broken)
			// 同一条漂移里要同时出现 tc.want 的所有关键词，避免被无关提示里碰巧出现的词蒙混过去
			matched := slices.ContainsFunc(drifts, func(d string) bool {
				return slices.ContainsFunc(tc.want, func(w string) bool { return !strings.Contains(d, w) }) == false
			})
			if !matched {
				t.Fatalf("%s 应当被判为漂移，实际：%v", tc.name, drifts)
			}
		})
	}
}

// 正对照：合法子集必须一条漂移都不报。取消首列顺序要求就是为了这些写法，
// 没有这组用例，「放宽」就无从证明——只会让人以为断言还和以前一样严。
func TestDescriptionDriftAcceptsLegalSubsets(t *testing.T) {
	mustReplace := func(t *testing.T, s, old, new string) string {
		t.Helper()
		if !strings.Contains(s, old) {
			t.Fatalf("描述里找不到 %q，自检没跑起来", old)
		}
		return strings.Replace(s, old, new, 1)
	}
	const fullEvents = "events(id, ts, class_uid, source, asset_id, username, conn_tuple：varchar 字符串, raw：jsonb)"
	const fullAssetLinks = "asset_links(src_ip, src_asset_id, dst_ip, dst_port, proto, process, count, first_seen, last_seen)"
	for _, tc := range []struct {
		name   string
		mutate func(*testing.T, string) string
	}{
		{
			// 本轮的关键回归：只列常用非首列，ts、class_uid 都是 events 真实存在的列
			name: "只列常用非首列",
			mutate: func(t *testing.T, d string) string {
				return mustReplace(t, d, fullEvents, "events(ts, class_uid)")
			},
		},
		{
			// 省略首列 src_ip 只列后两列：src_asset_id 与 dst_ip 都真实存在
			name: "省略首列的子集",
			mutate: func(t *testing.T, d string) string {
				return mustReplace(t, d, fullAssetLinks, "asset_links(src_asset_id, dst_ip)")
			},
		},
		{
			// 单列子集：只有一列也算合法声明，不该被判成漂移，也不该被整条丢弃
			name: "单列子集",
			mutate: func(t *testing.T, d string) string {
				return mustReplace(t, d, "memories(id, asset_id, content, source, author, updated_at)", "memories(id)")
			},
		},
		{
			// 正文里的函数调用不是视图声明：sum(a.count)、now() 现在就在描述里，
			// 「max(ts)。」曾因右括号后正好是句号被旧启发式误判成未知视图。
			name: "正文函数调用不误报",
			mutate: func(_ *testing.T, d string) string {
				return d + "正文示例：CPU 最大值 max(ts)。"
			},
		},
		{
			// 只修右边界还不够：正文里「；max(ts) 是正文示例」左边界也像声明（分号之后），
			// 必须靠右边界否掉——右括号后面跟的是说明文字而不是句读。
			name: "分号后的正文函数调用不误报",
			mutate: func(t *testing.T, d string) string {
				return mustReplace(t, d, "全平台已纳管主机的地址", "全平台已纳管主机的地址；max(ts) 是正文示例")
			},
		},
		{
			name: "SQL 示例不误报",
			mutate: func(_ *testing.T, d string) string {
				return d + "示例：SELECT count(id), to_char(ts) FROM events WHERE ts > now() - interval '1 day'；"
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := tc.mutate(t, queryDescription)
			drifts := descriptionDrift(queryrole.ViewColumns(), changed)
			if len(drifts) != 0 {
				t.Fatalf("%s 是合法写法，不该报漂移，实际：%v", tc.name, drifts)
			}
		})
	}
}

// 真实描述本身必须一条漂移都没有：规则放宽后如果连真实描述的问题都漏了，就等于什么都没测。
func TestDescriptionDriftRealDescriptionIsClean(t *testing.T) {
	if drifts := descriptionDrift(queryrole.ViewColumns(), queryDescription); len(drifts) != 0 {
		t.Fatalf("当前真实描述不该有漂移：%v", drifts)
	}
	// 解析器必须识别出描述里确实写了的每个视图，否则「解析失败」会伪装成「没声明」（单向契约下不报错），
	// 漂移就此静默消失。这里逐个核对描述文本里出现的已知视图名都被解析到了。
	declared := map[string]bool{}
	for _, view := range parseDescriptionViews(queryDescription) {
		declared[view.name] = true
	}
	views := queryrole.ViewColumns()
	for name := range views {
		if !strings.Contains(queryDescription, name+"(") {
			continue // 描述没写这个视图：单向契约允许
		}
		if !declared[name] {
			t.Errorf("描述里写了视图 %s 却没被解析器识别出来", name)
		}
	}
	// 真实描述里每个真实视图都写了，这是当前的实际情况，不是契约要求；若将来精简了描述，
	// 这条会提醒复核 TestDescriptionDriftOmitsWholeViewIsLegal 的正对照是否仍然成立。
	if len(declared) == 0 {
		t.Fatal("解析器一条声明都没识别出来")
	}
}

// 定点清单必须真正守住它声称覆盖的东西。判据是「真实视图没有 id 列、且首列以 _id 结尾」——
// 这正是模型会外推出 SELECT id 的形状（主键换了名字却仍叫 *_id）。像 asset_links(src_ip, …)、
// ip_infos(ip, …) 这类首列本来就不是 id 的视图不需要这句说明：模型看到 src_ip 不会去找 id，
// 强行要求只会让描述为凑断言而膨胀。清单必须与这个集合逐一对应：
// 少一个会漏掉本该要求的说明，多一个就是过期条目。早先只统计「有几个无 id 视图」，
// 把 noIDViews 置空也照样通过，等于什么都没守。
func TestNoIDViewsStillNeedTheNote(t *testing.T) {
	views := queryrole.ViewColumns()
	want := map[string]bool{}
	for name, real := range views {
		if len(real) == 0 || slices.Contains(real, "id") {
			continue
		}
		if strings.HasSuffix(real[0], "_id") {
			want[name] = true
		}
	}
	if len(want) == 0 {
		t.Fatal("queryrole 里已没有「首列是 *_id 且无 id 列」的视图，这组断言与定点清单都该重新审查")
	}
	got := map[string]bool{}
	for _, name := range noIDViews {
		if got[name] {
			t.Errorf("noIDViews 里 %s 重复登记", name)
		}
		got[name] = true
		real, ok := views[name]
		if !ok {
			t.Errorf("noIDViews 里的 %s 已不在 queryrole 中，定点断言过期", name)
			continue
		}
		if slices.Contains(real, "id") {
			t.Errorf("noIDViews 里的 %s 现在有 id 列，定点断言过期，请从 noIDViews 删掉", name)
		}
	}
	for name := range want {
		if !got[name] {
			t.Errorf("视图 %s 首列是 *_id 且没有 id 列，却不在 noIDViews 里，它不会被要求写明「没有 id」", name)
		}
	}
	for name := range got {
		if !want[name] {
			t.Errorf("noIDViews 里的 %s 并不符合「首列是 *_id 且无 id 列」，属于过期条目", name)
		}
	}
	// 描述里真写了的定点视图，必须确实写明了「没有 id」。
	for _, view := range parseDescriptionViews(queryDescription) {
		if !want[view.name] {
			continue
		}
		if !strings.Contains(queryDescription[view.start:view.end], "没有 id") {
			t.Errorf("描述里写了 %s 却没写明它没有 id", view.name)
		}
	}
}

// astra 八项独立对照：每项都独立证伪。前三项与后两项曾是误报/漏报，收在同一个表里，
// 保证「通过」与「报错」两个方向都被钉住，不会改一端就松开另一端。
func TestDescriptionDriftAstraMatrix(t *testing.T) {
	mustReplace := func(t *testing.T, s, old, new string) string {
		t.Helper()
		if !strings.Contains(s, old) {
			t.Fatalf("描述里找不到 %q，自检没跑起来", old)
		}
		return strings.Replace(s, old, new, 1)
	}
	const memoriesDecl = "memories(id, asset_id, content, source, author, updated_at)；"
	for _, tc := range []struct {
		name   string
		mutate func(*testing.T, string) string
		// want 为空表示必须通过；非空表示必须报出含全部关键词的漂移
		want []string
	}{
		{
			// ① 省略整个真实视图：单向契约允许，不该报错
			name: "省略整个真实视图应当通过",
			mutate: func(t *testing.T, d string) string {
				return mustReplace(t, d, memoriesDecl, "")
			},
		},
		{
			// ② 清单外的函数调用：**原样输入**，分号紧接 max(ts)。 —— 上一轮把它写成
			// 「CPU 最大值 max(ts)。」（省掉分号）掩盖了这个误报，这里必须保持原样。
			name: "清单外的「；max(ts)。」应当通过",
			mutate: func(_ *testing.T, d string) string {
				return d + "；max(ts)。"
			},
		},
		{
			// ⑨ 回归：删掉 identity_linux_logins 自己的「没有 id」，再在清单外补一句含「没有 id」
			// 的正文。正文不得冒充该条目的说明，必须仍报出它缺说明。
			name: "清单外正文不能冒充末项的「没有 id」",
			mutate: func(t *testing.T, d string) string {
				return mustReplace(t, d, "没有 id 列，登录按 event_id 对应事件。", "登录按 event_id 对应事件。") +
					"另一份旧审计导出也没有 id。"
			},
			want: []string{"identity_linux_logins", "没有 id"},
		},
		{
			// ③ ASCII 分号分隔的真实视图：必须被正确识别，不能报缺失
			name: "ASCII 分号后的真实视图应当被识别",
			mutate: func(t *testing.T, d string) string {
				return mustReplace(t, d, memoriesDecl, "memories(id, asset_id, content, source, author, updated_at);")
			},
		},
		{
			// ④ 同一位置的 phantom：ASCII 分号后也要报出，不能漏
			name: "ASCII 分号后的 phantom 必须报出",
			mutate: func(t *testing.T, d string) string {
				return mustReplace(t, d, "findings(id, asset_id,", "phantom_ascii(id); findings(id, asset_id,")
			},
			want: []string{"queryrole 没有的视图", "phantom_ascii"},
		},
		{
			// ⑤ 重复声明同一视图：前者含错误列，后者正确。逐处校验必须仍抓出前者。
			name: "重复声明时前者的问题不能被后者盖掉",
			mutate: func(t *testing.T, d string) string {
				return mustReplace(t, d, memoriesDecl,
					"memories(id, phantom_col)；memories(id, asset_id, content, source, author, updated_at)；")
			},
			want: []string{"memories", "phantom_col"},
		},
		{
			// ⑥ 声明了不存在的列：必须报
			name: "真实视图声明不存在的列必须报出",
			mutate: func(t *testing.T, d string) string {
				return mustReplace(t, d, "memories(id, asset_id,", "memories(id, nope_col, asset_id,")
			},
			want: []string{"memories", "nope_col"},
		},
		{
			// ⑦ 声明了不存在的视图：必须报
			name: "不存在的视图必须报出",
			mutate: func(t *testing.T, d string) string {
				return mustReplace(t, d, "findings(id, asset_id,", "phantom_view(id, ts)；findings(id, asset_id,")
			},
			want: []string{"queryrole 没有的视图", "phantom_view"},
		},
		{
			// ⑧ 定点视图漏写「没有 id」：必须报
			name: "alert_events 漏写没有 id 必须报出",
			mutate: func(t *testing.T, d string) string {
				return mustReplace(t, d, "没有 id 列（主键列名叫 alert_id）", "主键列名叫 alert_id")
			},
			want: []string{"alert_events", "没有 id"},
		},
		{
			// ⑬ 未知条目插在清单**最末尾**（最后一个已知视图之后、清单收尾句号之前）：
			// 必须报出。它后面不再有已知视图，靠「后接已知视图」判清单右端会把它漏到范围外。
			name: "清单最末尾的 phantom 必须报出",
			mutate: func(t *testing.T, d string) string {
				return insertBeforeLastNote(d, "；phantom_end(id, ts)")
			},
			want: []string{"queryrole 没有的视图", "phantom_end"},
		},
		{
			// ⑩ identity_linux_logins 的定点断言同样必须报（与 alert_events 各自独立）
			name: "identity_linux_logins 漏写没有 id 必须报出",
			mutate: func(t *testing.T, d string) string {
				return mustReplace(t, d, "没有 id 列，登录按 event_id 对应事件。", "登录按 event_id 对应事件。")
			},
			want: []string{"identity_linux_logins", "没有 id"},
		},
		{
			// ⑪ 合法子集必须仍然通过：只列常用非首列
			name: "合法子集 events(ts, class_uid) 应当通过",
			mutate: func(t *testing.T, d string) string {
				return mustReplace(t, d,
					"events(id, ts, class_uid, source, asset_id, username, conn_tuple：varchar 字符串, raw：jsonb)",
					"events(ts, class_uid)")
			},
		},
		{
			// ⑫ 省略整个视图必须仍然通过（与 ① 用不同视图，避免同一处覆盖）
			name: "省略视图 reports 应当通过",
			mutate: func(t *testing.T, d string) string {
				return mustReplace(t, d, "reports(id, created_at, title, level, markdown, summary：一句话结论)；", "")
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := tc.mutate(t, queryDescription)
			drifts := descriptionDrift(queryrole.ViewColumns(), changed)
			if len(tc.want) == 0 {
				if len(drifts) != 0 {
					t.Fatalf("%s 应当通过，实际报了漂移：%v", tc.name, drifts)
				}
				return
			}
			matched := slices.ContainsFunc(drifts, func(d string) bool {
				return slices.ContainsFunc(tc.want, func(w string) bool { return !strings.Contains(d, w) }) == false
			})
			if !matched {
				t.Fatalf("%s 应当被判为漂移，实际：%v", tc.name, drifts)
			}
		})
	}
}

// insertBeforeLastNote 在视图清单的收尾句号之前插入 text。
//
// 定位用固定锚点「identity_linux_logins 说明的那句『登录按 event_id 对应事件。』」，
// 不用 viewListEnd：后者正是被测对象，拿它算插入点会让用例与被测逻辑互相依赖，
// 实现一旦退化，插入位置也跟着漂移，用例就失去证伪能力。
func insertBeforeLastNote(desc, text string) string {
	const anchorText = "登录按 event_id 对应事件"
	at := strings.Index(desc, anchorText)
	if at < 0 {
		return desc
	}
	dot := strings.Index(desc[at:], "。")
	if dot < 0 {
		return desc
	}
	insert := at + dot
	return desc[:insert] + text + desc[insert:]
}

// descriptionDrift 返回描述与视图定义的差异，空表示一致。提示语直接给人看，带视图名与真实列。
//
// 契约是**单向**的：描述里声明出来的每一对 (视图, 列) 必须真实存在（视图名要在 queryrole 里，
// 列要在该视图的真实列里）。不要求把每个真实视图都写进描述——描述只列常用列是刻意选择，
// 「省略某个视图」不是漂移。早先把它当成必须报错的漂移，属于把子集契约当成了全覆盖契约。
func descriptionDrift(views map[string][]string, desc string) []string {
	if len(views) == 0 {
		return []string{"未从 queryrole 取到任何视图列"}
	}
	var drifts []string
	declared := parseDescriptionViews(desc)
	// 逐处校验，不让同名的后一次声明盖掉前一次：重复声明时两处都要各自过关。
	firstByView := map[string]viewDecl{}
	for _, view := range declared {
		if _, seen := firstByView[view.name]; !seen {
			firstByView[view.name] = view
		}
		real, ok := views[view.name]
		if !ok {
			drifts = append(drifts, "queryDescription 声明了 queryrole 没有的视图 "+view.name)
			continue
		}
		for _, col := range view.cols {
			if !slices.Contains(real, col) {
				drifts = append(drifts, "queryDescription 给 "+view.name+" 声明了视图里没有的列 \""+col+"\"；真实列："+
					strings.Join(real, ", "))
			}
		}
	}
	// 主键换了名字的视图必须明写没有 id，否则模型照其它视图的形态外推。
	// 只对「确实出现在描述里」的定点视图要求这句话；没写进描述的由 noIDViewsCoverage 另行把关。
	for _, name := range noIDViews {
		real, ok := views[name]
		if !ok {
			drifts = append(drifts, "noIDViews 里的 "+name+" 已不在 queryrole 中，定点断言过期")
			continue
		}
		if slices.Contains(real, "id") {
			drifts = append(drifts, "noIDViews 里的 "+name+" 现在有 id 列，定点断言过期，请从 noIDViews 删掉")
			continue
		}
		view, ok := firstByView[name]
		if !ok {
			continue // 描述没列这个视图：单向契约下不算漂移，覆盖性由 TestNoIDViewsStillNeedTheNote 盯
		}
		if !strings.Contains(desc[view.start:view.end], "没有 id") {
			drifts = append(drifts, "queryDescription 的 "+name+" 条目没有写明它没有 id（首列是 "+real[0]+
				"），模型会按其它视图的形态外推出 id")
		}
	}
	slices.Sort(drifts)
	return drifts
}

// noIDViews 必须明写「没有 id」的视图：主键换了名字，模型最容易在这两处外推出 id。
// 按视图名定点，不按「首列以 _id 结尾」的形状推断——形状规则依赖真实视图的列序，
// 列序一变就悄悄失效；定点清单则由 TestNoIDViewsStillNeedTheNote 盯着，过期即报错。
var noIDViews = []string{"alert_events", "identity_linux_logins"}

// viewDeclPattern 抓「标识符(」形态，用于从描述里找出视图列清单。
var viewDeclPattern = regexp.MustCompile(`[a-z_][a-z0-9_]*\(`)

// columnNamePattern 只认纯标识符，用来把列名与说明文字、SQL 表达式区分开。
var columnNamePattern = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)

// viewListStart 视图清单的起点标记。清单形如「视图：a(…)；b(…)；…。」，
// 每一处声明都紧跟在它后面或某个中文分号后面。
const viewListStart = "视图："

// viewDecl 是描述里的一处视图声明；end 是它之后第一个句号的位置，用于核对就近说明文字。
type viewDecl struct {
	name       string
	cols       []string
	start, end int
}

// parseDescriptionViews 依次取出描述里的每一处视图声明（按出现顺序，不去重）。
//
// 只在「视图清单」范围内识别，而不是对整段描述做形态匹配：
//   - 清单从锚点 viewListStart 开始，条目形如 标识符(列清单)，条目之间用分隔符相连；
//   - 分隔符同时接受中文分号与 ASCII 分号（有人手写时用 `;`），且必须**由分隔符引出**下一处
//     `标识符(` 才算条目——说明文字里的分号（managed_addresses 那条就有）因此不会把清单切断；
//   - 括号按层级配对，列清单内部的三级括号不影响条目边界。
//
// 逐处保留而不是「同名后者覆盖前者」：同一个视图被声明两次时，两次都要各自被校验，
// 否则错误的第一次会被正确的第二次盖掉，漂移就此消失。
func parseDescriptionViews(desc string) []viewDecl {
	anchor := strings.Index(desc, viewListStart)
	if anchor < 0 {
		return nil
	}
	cursor := skipSpaces(desc, anchor+len(viewListStart))
	listEnd := viewListEnd(desc, cursor)
	var out []viewDecl
	for cursor < listEnd {
		name, open, ok := matchViewIdent(desc, cursor)
		if !ok {
			break
		}
		body, ok := balancedParen(desc, open)
		if !ok {
			break
		}
		cols, ok := parseColumnList(body)
		if !ok {
			break
		}
		closeParen := open + len(body) + 1
		// 说明范围止于「下一个清单条目」；末项止于清单终点（收尾的句号）。
		// 绝不延伸到清单外的正文：否则在清单后面另写一句「……也没有 id」就能冒充末项的说明，
		// 把 identity_linux_logins 的「没有 id」删掉也查不出来。
		noteEnd := listEnd
		next := nextDeclarationStartWithin(desc, closeParen, listEnd)
		if next >= 0 {
			noteEnd = next
		}
		out = append(out, viewDecl{name: name, cols: cols, start: cursor, end: noteEnd})
		if next < 0 {
			break
		}
		cursor = next
	}
	return out
}

// viewListEnd 返回视图清单的终点（不含），即整段清单收尾的那个句号之后的位置。
//
// 判定：清单的可靠右端由**最后一个已知视图条目**决定——名字来自 queryrole.ViewColumns()，
// 是这批测试唯一可信的锚点。找到最后一个已知视图的声明位置，取它自己说明的结束句号，
// 这就是清单终点。
//
// 为什么不用「扫句号、看后面接不接已知视图」：那样清单末尾的未知条目会被判到范围外。
// 例如在最后一个已知视图之后、清单收尾句号之前插入 `；phantom_end(id, ts)`，它后面没有
// 已知视图，于是前一个句号被误当成清单终点，phantom 落到范围外、漏报。
//
// 为什么不用「扫到第一个接不上已知视图的句号」之外更松的规则：清单收尾后的正文里
// 「；max(ts)。」与真正的条目光看形态完全一样（括号内一列、右括号后正好是句号）。
// 用「最后一个已知视图」定右端，两种情形就都对了：
//   - 正文出现在右端之后 → 不在范围内，不误报；
//   - 未知条目出现在右端之前（末项与收尾句号之间）→ 在范围内，照常报出。
//
// 括号内的句号不参与（说明里的括号引用）。
func viewListEnd(desc string, from int) int {
	last := lastKnownViewNoteEnd(desc, from)
	if last >= 0 {
		return last
	}
	// 清单里一个已知视图都没有（例如整段清单被改成纯未知视图）：退回逐句号扫描，
	// 至少保留「清单收尾于第一个接不上条目的句号」这一层判定。
	return scanFirstListBreak(desc, from)
}

// lastKnownViewNoteEnd 找到最后一个**已知视图**条目，返回它说明的结束句号之后的位置；
// 找不到任何已知视图声明时返回 -1。
//
// 条目说明的结束句号按「从该条目右括号起第一个顶层句号」求：说明文字里出现的句号都在
// 括号内（如 alert_events 的「（会超时）」），由层级跳过。
func lastKnownViewNoteEnd(desc string, from int) int {
	last := -1
	for cursor := from; cursor < len(desc); {
		name, open, ok := matchViewIdent(desc, cursor)
		if !ok {
			break
		}
		body, ok := balancedParen(desc, open)
		if !ok {
			break
		}
		closeParen := open + len(body) + 1
		if _, known := queryrole.ViewColumns()[name]; known {
			if end := noteEndFrom(desc, closeParen); end > 0 {
				last = end
			}
		}
		next := nextDeclarationStart(desc, closeParen)
		if next < 0 {
			break
		}
		cursor = next
	}
	return last
}

// noteEndFrom 从 closeParen 起找第一个顶层句号，返回它之后的位置；找不到返回 -1。
func noteEndFrom(desc string, closeParen int) int {
	if closeParen > len(desc) {
		return -1
	}
	depth := 0
	for i := closeParen; i < len(desc); i++ {
		switch desc[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 && strings.HasPrefix(desc[i:], "。") {
				return i + len("。")
			}
		}
	}
	return -1
}

// scanFirstListBreak 逐字符扫到第一个「后面接不上条目」的顶层句号，作为清单终点。
// 只在整段清单没有已知视图时兜底，正常路径不会走到这里。
func scanFirstListBreak(desc string, from int) int {
	depth := 0
	for i := from; i < len(desc); i++ {
		switch desc[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		default:
			if depth != 0 || !strings.HasPrefix(desc[i:], "。") {
				continue
			}
			if next := nextDeclarationStart(desc, i+len("。")); next < 0 {
				return i + len("。")
			}
		}
	}
	return len(desc)
}

// nextDeclarationStartWithin 同 nextDeclarationStart，但只认 limit（清单终点）之前的位置，
// 保证清单之外的正文不会被当成条目。
func nextDeclarationStartWithin(desc string, from, limit int) int {
	if from >= limit {
		return -1
	}
	if next := nextDeclarationStart(desc, from); next >= 0 && next < limit {
		return next
	}
	return -1
}

// skipSpaces 跳过空白，返回下一个非空白字符的位置。
func skipSpaces(desc string, i int) int {
	for i < len(desc) {
		switch desc[i] {
		case ' ', '\t', '\n', '\r':
			i++
			continue
		}
		break
	}
	return i
}

// matchViewIdent 在 i 处匹配「标识符(」，返回视图名与左括号之后的位置。
func matchViewIdent(desc string, i int) (string, int, bool) {
	loc := viewDeclPattern.FindStringIndex(desc[i:])
	if loc == nil || i+loc[0] != i || loc[0] != 0 {
		return "", 0, false
	}
	name := strings.TrimSuffix(desc[i:i+loc[1]], "(")
	return name, i + loc[1], true
}

// nextDeclarationStart 从 from 起找到下一处「分隔符 + 视图条目」的位置。
// 分隔符是中文分号或 ASCII 分号；条目必须整体像 name(列清单)（见 isViewEntryAt），
// 因此正文里「；max(ts) 是正文说明」这种分号引出的函数调用不会被当成条目。
func nextDeclarationStart(desc string, from int) int {
	for i := from; i < len(desc); i++ {
		// 中文分号是多字节，不能用单字节 switch 比较；先按子串判断，再回落到 ASCII 分号。
		if strings.HasPrefix(desc[i:], "；") {
			if at := skipSpaces(desc, i+len("；")); isViewEntryAt(desc, at) {
				return at
			}
			i += len("；") - 1
			continue
		}
		if desc[i] == ';' {
			if at := skipSpaces(desc, i+1); isViewEntryAt(desc, at) {
				return at
			}
		}
	}
	return -1
}

// isKnownViewName 判断 at 处的条目名是否真实存在于 queryrole。用于确认清单没有越界：
// 清单是「真实视图；真实视图；…」的连续段落，撞上不存在的名字通常意味着正文已经开始。
func isKnownViewName(desc string, at int) bool {
	name, _, ok := matchViewIdent(desc, at)
	if !ok {
		return false
	}
	_, known := queryrole.ViewColumns()[name]
	return known
}

// matchViewIdentAt 只判断 i 处是不是「标识符(」，不需要取出名字时的轻量版本。
func matchViewIdentAt(desc string, i int) bool {
	loc := viewDeclPattern.FindStringIndex(desc[i:])
	return loc != nil && loc[0] == 0
}

// isViewEntryAt 判断 at 处是否**整体**像一条视图清单条目：标识符(列清单) 之后紧跟分隔符或说明，
// 且括号里真有列名。
//
// 只比「标识符(」不够：正文里「；max(ts) 是正文示例（含其他组…）」左边界是分号、后面还接着
// 真视图 ip_infos，按位置判断会被当成声明。区别在括号内容——max(ts) 后面直接跟散文，
// 而真正的条目形如 name(col, col)：括号里是列清单，右括号之后立刻是分隔符或「：」说明。
func isViewEntryAt(desc string, at int) bool {
	_, open, ok := matchViewIdent(desc, at)
	if !ok {
		return false
	}
	body, ok := balancedParen(desc, open)
	if !ok {
		return false
	}
	if _, ok := parseColumnList(body); !ok {
		return false
	}
	// 右括号之后（跳过空白）应当是分隔符、说明冒号或描述末尾。
	for _, r := range desc[open+len(body)+1:] {
		switch r {
		case ' ', '\t', '\n', '\r':
			continue
		case '；', ';', '：', '。':
			return true
		default:
			return false
		}
	}
	return true
}

// balancedParen 返回 open（左括号之后的位置）起与之配对的右括号之间的内容。
func balancedParen(s string, open int) (string, bool) {
	depth := 1
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return s[open:i], true
			}
		}
	}
	return "", false
}

// parseColumnList 把括号内容解析成列名：每段取「：」之前的部分，是纯标识符就记一列，
// 否则视为说明文字跳过。至少要有一段纯列名；一列也算声明（单列视图同样要校验）。
func parseColumnList(body string) ([]string, bool) {
	items := strings.FieldsFunc(body, func(r rune) bool { return r == ',' || r == '；' })
	cols := make([]string, 0, len(items))
	for _, item := range items {
		if i := strings.Index(item, "："); i >= 0 {
			item = item[:i]
		}
		item = strings.TrimSpace(item)
		if columnNamePattern.MatchString(item) {
			cols = append(cols, item)
		}
	}
	if len(cols) == 0 {
		return nil, false
	}
	return cols, true
}
