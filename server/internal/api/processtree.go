package api

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/alert"
	entasset "openxdr/server/ent/asset"
	entevent "openxdr/server/ent/event"
	"openxdr/server/internal/sigma"
)

const (
	maxProcessTreeSeeds    = 500
	maxProcessTreeNodes    = 80
	maxAncestorDepth       = 10
	maxDescendantDepth     = 4
	maxChildrenPerQuery    = 120
	maxSiblingsPerParent   = 40
	siblingWindowBefore    = 2 * time.Minute
	siblingWindowAfter     = 5 * time.Minute
	descendantWindowBefore = 5 * time.Minute
	descendantWindowAfter  = 15 * time.Minute
)

type processTreeAlert struct {
	ID       uuid.UUID `json:"id"`
	RuleID   string    `json:"ruleId"`
	Title    string    `json:"title"`
	Severity int16     `json:"severity"`
	Ts       time.Time `json:"ts"`
}

type processTreeNode struct {
	ID           string             `json:"id"`
	ParentID     string             `json:"parentId,omitempty"`
	AssetID      string             `json:"assetId,omitempty"`
	Hostname     string             `json:"hostname,omitempty"`
	Name         string             `json:"name"`
	Executable   string             `json:"executable,omitempty"`
	CmdLine      string             `json:"cmdLine,omitempty"`
	Args         []string           `json:"args,omitempty"`
	PID          int                `json:"pid,omitempty"`
	PPID         int                `json:"ppid,omitempty"`
	Username     string             `json:"username,omitempty"`
	Container    string             `json:"container,omitempty"`
	StartedAt    *time.Time         `json:"startedAt,omitempty"`
	EndedAt      *time.Time         `json:"endedAt,omitempty"`
	Terminated   bool               `json:"terminated"`
	Synthetic    bool               `json:"synthetic,omitempty"`
	Alerted      bool               `json:"alerted,omitempty"`
	MaxSeverity  int16              `json:"maxSeverity,omitempty"`
	Alerts       []processTreeAlert `json:"alerts,omitempty"`
	EventCount   int                `json:"eventCount"`
	FileCount    int                `json:"fileCount,omitempty"`
	NetworkCount int                `json:"networkCount,omitempty"`
	DNSCount     int                `json:"dnsCount,omitempty"`
	Raw          json.RawMessage    `json:"raw,omitempty"`
}

type processTreeEdge struct {
	From    string `json:"from"`
	To      string `json:"to"`
	DeltaMs *int64 `json:"deltaMs,omitempty"`
}

type processTreeResponse struct {
	Nodes     []processTreeNode `json:"nodes"`
	Edges     []processTreeEdge `json:"edges"`
	Truncated bool              `json:"truncated,omitempty"`
}

type parsedProcRaw struct {
	ActivityID int `json:"activity_id"`
	Process    struct {
		Name    string   `json:"name"`
		PID     int      `json:"pid"`
		CmdLine string   `json:"cmd_line"`
		Args    []string `json:"args"`
		File    struct {
			Path string `json:"path"`
		} `json:"file"`
		User struct {
			Name string `json:"name"`
		} `json:"user"`
		ParentProcess struct {
			Name    string `json:"name"`
			PID     int    `json:"pid"`
			CmdLine string `json:"cmd_line"`
			File    struct {
				Path string `json:"path"`
			} `json:"file"`
		} `json:"parent_process"`
	} `json:"process"`
	Actor struct {
		User struct {
			Name string `json:"name"`
		} `json:"user"`
	} `json:"actor"`
	Container struct {
		Name    string `json:"name"`
		Runtime string `json:"runtime"`
		UID     string `json:"uid"`
	} `json:"container"`
}

// getIncidentProcessTree 还原事件的完整进程血缘树（多级祖先 + 同级/子进程分支 + 父子时间差 + 退出状态）。
func getIncidentProcessTree(db *ent.Client, rules sigma.Catalog) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := uuid.Parse(r.PathValue("id"))
		if err != nil {
			http.Error(w, "无效的 incident id", http.StatusBadRequest)
			return
		}
		if !incidentVisible(w, r, db, id, "viewer") {
			return
		}
		resp, err := buildIncidentProcessTree(r.Context(), db, rules, id)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, resp)
	}
}

func buildIncidentProcessTree(ctx context.Context, db *ent.Client, rules sigma.Catalog, incidentID uuid.UUID) (processTreeResponse, error) {
	alerts, err := db.Alert.Query().
		Where(alert.IncidentIDEQ(incidentID)).
		Order(ent.Asc(alert.FieldTs)).
		Limit(maxProcessTreeSeeds).
		WithEvent().
		WithAsset(func(q *ent.AssetQuery) { q.Select(entasset.FieldID, entasset.FieldHostname) }).
		All(ctx)
	if err != nil {
		return processTreeResponse{}, err
	}

	nodes := map[uuid.UUID]*processTreeNode{}
	syntheticNodes := map[string]*processTreeNode{}
	seedOrder := make([]uuid.UUID, 0)
	seedSet := map[uuid.UUID]bool{}
	seedTs := map[uuid.UUID]time.Time{}
	assetSet := map[uuid.UUID]bool{}
	var minTs, maxTs time.Time

	addSeed := func(guid uuid.UUID, ts time.Time) {
		if !seedSet[guid] {
			seedSet[guid] = true
			seedOrder = append(seedOrder, guid)
		}
		if cur, ok := seedTs[guid]; !ok || ts.Before(cur) {
			seedTs[guid] = ts
		}
	}

	for _, al := range alerts {
		if minTs.IsZero() || al.Ts.Before(minTs) {
			minTs = al.Ts
		}
		if al.LastTs != nil && al.LastTs.After(maxTs) {
			maxTs = *al.LastTs
		}
		if al.Ts.After(maxTs) {
			maxTs = al.Ts
		}
		if al.AssetID != nil {
			assetSet[*al.AssetID] = true
		}
		evt := al.Edges.Event
		if evt != nil && evt.AssetID != nil {
			assetSet[*evt.AssetID] = true
		}
		if evt == nil || evt.ProcessGUID == nil {
			continue
		}
		guid := *evt.ProcessGUID
		addSeed(guid, evt.Ts)
		node := ensureProcNode(nodes, guid, evt, al.Edges.Asset)
		title := rules.TitleOf(al.RuleID)
		if title == "" {
			title = al.RuleID
		}
		node.Alerted = true
		if al.Severity > node.MaxSeverity {
			node.MaxSeverity = al.Severity
		}
		node.Alerts = append(node.Alerts, processTreeAlert{
			ID: al.ID, RuleID: al.RuleID, Title: title, Severity: al.Severity, Ts: al.Ts,
		})
	}

	if len(seedOrder) == 0 {
		return processTreeResponse{Nodes: []processTreeNode{}, Edges: []processTreeEdge{}}, nil
	}

	truncated := false
	if len(alerts) == maxProcessTreeSeeds {
		// 种子被截断：时间窗口仍按事件全部告警计算，并告知前端
		truncated = true
		lo, hi, err := incidentAlertSpan(ctx, db, incidentID)
		if err != nil {
			return processTreeResponse{}, err
		}
		if lo.Before(minTs) {
			minTs = lo
		}
		if hi.After(maxTs) {
			maxTs = hi
		}
	}

	assetIDs := make([]uuid.UUID, 0, len(assetSet))
	for aid := range assetSet {
		assetIDs = append(assetIDs, aid)
	}

	// 1. 从种子向上追溯祖先链（最多 10 层）。parentOf 跨种子共享：
	//    已查过的进程不再查库，同一条 sshd → systemd 链只走一遍；uuid.Nil 表示链到头。
	parentOf := map[uuid.UUID]uuid.UUID{}
	directParents := map[uuid.UUID]timeSpan{}
	// 进程不可能晚于事件窗口才创建：给上界让分区裁掉之后的日分区
	creationBefore := maxTs.Add(descendantWindowAfter)
	// 种子的创建事件一次查完：每个种子各查一遍要探全部日分区，喷洒类事件的种子能上百个
	created, err := queryProcessCreations(ctx, db, seedOrder, assetIDs, creationBefore)
	if err != nil {
		return processTreeResponse{}, err
	}
	for _, seed := range seedOrder {
		cur := seed
		for depth := 0; depth < maxAncestorDepth; depth++ {
			parentGUID, seen := parentOf[cur]
			if !seen {
				if _, inTree := nodes[cur]; !inTree && len(nodes) >= maxProcessTreeNodes {
					truncated = true
					break
				}
				var err error
				parentGUID, err = walkProcessParent(ctx, db, nodes, syntheticNodes, created, cur, assetIDs, creationBefore)
				if err != nil {
					return processTreeResponse{}, err
				}
				parentOf[cur] = parentGUID
			}
			if parentGUID == uuid.Nil {
				break
			}
			if depth == 0 {
				directParents[parentGUID] = directParents[parentGUID].add(seedTs[seed])
			}
			if seen {
				break
			}
			cur = parentGUID
		}
	}

	// 2. 展开直接父进程的同期兄弟进程（紧缩时间窗口，还原同一终端会话执行的一串命令）
	if len(nodes) < maxProcessTreeNodes && len(directParents) > 0 {
		for parentGUID, span := range directParents {
			if len(nodes) >= maxProcessTreeNodes {
				truncated = true
				break
			}
			q := db.Event.Query().
				Where(
					entevent.ParentProcessGUIDEQ(parentGUID),
					entevent.ClassUIDEQ(1007),
					entevent.TsGTE(span.lo.Add(-siblingWindowBefore)),
					entevent.TsLTE(span.hi.Add(siblingWindowAfter)),
				).
				Order(ent.Asc(entevent.FieldTs)).
				WithAsset(func(aq *ent.AssetQuery) { aq.Select(entasset.FieldID, entasset.FieldHostname) }).
				Limit(maxSiblingsPerParent + 1) // 多取一条才能区分"恰好满"和"被截断"
			if len(assetIDs) > 0 {
				q = q.Where(entevent.AssetIDIn(assetIDs...))
			}
			sibs, err := q.All(ctx)
			if err != nil {
				return processTreeResponse{}, err
			}
			if len(sibs) > maxSiblingsPerParent {
				truncated = true
				sibs = sibs[:maxSiblingsPerParent]
			}
			for _, ev := range sibs {
				if ev.ProcessGUID == nil || isProcExitRaw(ev.Raw) {
					continue
				}
				if _, exists := nodes[*ev.ProcessGUID]; !exists && len(nodes) >= maxProcessTreeNodes {
					truncated = true
					break
				}
				ensureProcNode(nodes, *ev.ProcessGUID, ev, ev.Edges.Asset)
			}
		}
	}

	// 3. 从种子与同期分支向下 BFS 展开子进程（最多 4 层）
	frontier := make([]uuid.UUID, 0, len(nodes))
	expanded := map[uuid.UUID]bool{}
	for guid := range nodes {
		// 不对远古祖先（例如 8 小时前的 sshd）做全量向下展开，只展开种子及其近期同级分支
		if seedSet[guid] || isRecentNode(nodes[guid], minTs, maxTs) {
			frontier = append(frontier, guid)
		}
	}
	for depth := 0; depth < maxDescendantDepth && len(frontier) > 0 && len(nodes) < maxProcessTreeNodes; depth++ {
		batch := make([]uuid.UUID, 0, len(frontier))
		for _, g := range frontier {
			if !expanded[g] {
				expanded[g] = true
				batch = append(batch, g)
			}
		}
		if len(batch) == 0 {
			break
		}
		q := db.Event.Query().
			Where(
				entevent.ParentProcessGUIDIn(batch...),
				entevent.ClassUIDEQ(1007),
				entevent.TsGTE(minTs.Add(-descendantWindowBefore)),
				entevent.TsLTE(maxTs.Add(descendantWindowAfter)),
			).
			Order(ent.Asc(entevent.FieldTs)).
			WithAsset(func(aq *ent.AssetQuery) { aq.Select(entasset.FieldID, entasset.FieldHostname) }).
			Limit(maxChildrenPerQuery + 1) // 多取一条才能区分"恰好满"和"被截断"
		if len(assetIDs) > 0 {
			q = q.Where(entevent.AssetIDIn(assetIDs...))
		}
		children, err := q.All(ctx)
		if err != nil {
			return processTreeResponse{}, err
		}
		if len(children) > maxChildrenPerQuery {
			truncated = true
			children = children[:maxChildrenPerQuery]
		}
		var next []uuid.UUID
		for _, ev := range children {
			if ev.ProcessGUID == nil || isProcExitRaw(ev.Raw) {
				continue
			}
			guid := *ev.ProcessGUID
			if _, exists := nodes[guid]; !exists {
				if len(nodes) >= maxProcessTreeNodes {
					truncated = true
					break
				}
				next = append(next, guid)
			}
			ensureProcNode(nodes, guid, ev, ev.Edges.Asset)
		}
		frontier = next
	}

	// 4. 批量统计每个进程的关联事件数与退出状态（activity_id=2）
	allGUIDs := make([]uuid.UUID, 0, len(nodes))
	for g := range nodes {
		allGUIDs = append(allGUIDs, g)
	}
	if err := enrichProcessActivity(ctx, db, allGUIDs, assetIDs, minTs.Add(-descendantWindowBefore), maxTs.Add(descendantWindowAfter), nodes); err != nil {
		return processTreeResponse{}, err
	}

	// 5. 组装节点与带时间差的边
	nodeByID := make(map[string]*processTreeNode, len(nodes)+len(syntheticNodes))
	outNodes := make([]processTreeNode, 0, len(nodes)+len(syntheticNodes))
	for _, n := range nodes {
		nodeByID[n.ID] = n
	}
	for _, n := range syntheticNodes {
		nodeByID[n.ID] = n
	}
	for _, n := range nodeByID {
		// 如果 parentId 指向不在树里的节点，清掉 dangling parentId 避免前端画孤立边
		if n.ParentID != "" && nodeByID[n.ParentID] == nil {
			n.ParentID = ""
		}
		outNodes = append(outNodes, *n)
	}
	sort.Slice(outNodes, func(i, j int) bool {
		ti, tj := outNodes[i].StartedAt, outNodes[j].StartedAt
		if ti != nil && tj != nil && !ti.Equal(*tj) {
			return ti.Before(*tj)
		}
		if ti != nil && tj == nil {
			return true
		}
		if ti == nil && tj != nil {
			return false
		}
		return outNodes[i].ID < outNodes[j].ID
	})

	outEdges := make([]processTreeEdge, 0, len(outNodes))
	for i := range outNodes {
		n := &outNodes[i]
		if n.ParentID == "" {
			continue
		}
		edge := processTreeEdge{From: n.ParentID, To: n.ID}
		if p := nodeByID[n.ParentID]; p != nil && p.StartedAt != nil && n.StartedAt != nil {
			delta := n.StartedAt.Sub(*p.StartedAt).Milliseconds()
			if delta >= 0 {
				edge.DeltaMs = &delta
			}
		}
		outEdges = append(outEdges, edge)
	}

	return processTreeResponse{Nodes: outNodes, Edges: outEdges, Truncated: truncated}, nil
}

type timeSpan struct{ lo, hi time.Time }

func (s timeSpan) add(t time.Time) timeSpan {
	if s.lo.IsZero() || t.Before(s.lo) {
		s.lo = t
	}
	if t.After(s.hi) {
		s.hi = t
	}
	return s
}

// incidentAlertSpan 返回事件全部告警的时间跨度（含 last_ts），种子被截断时用来定时间窗口。
func incidentAlertSpan(ctx context.Context, db *ent.Client, incidentID uuid.UUID) (time.Time, time.Time, error) {
	var rows []struct {
		MinTs   time.Time  `json:"min_ts"`
		MaxTs   time.Time  `json:"max_ts"`
		MaxLast *time.Time `json:"max_last"`
	}
	err := db.Alert.Query().
		Where(alert.IncidentIDEQ(incidentID)).
		GroupBy(alert.FieldIncidentID).
		Aggregate(
			ent.As(ent.Min(alert.FieldTs), "min_ts"),
			ent.As(ent.Max(alert.FieldTs), "max_ts"),
			ent.As(ent.Max(alert.FieldLastTs), "max_last"),
		).
		Scan(ctx, &rows)
	if err != nil || len(rows) == 0 {
		return time.Time{}, time.Time{}, err
	}
	hi := rows[0].MaxTs
	if rows[0].MaxLast != nil && rows[0].MaxLast.After(hi) {
		hi = *rows[0].MaxLast
	}
	return rows[0].MinTs, hi, nil
}

// walkProcessParent 查进程的创建事件、并入树，返回父进程 GUID；链到头返回 uuid.Nil。
func walkProcessParent(ctx context.Context, db *ent.Client, nodes map[uuid.UUID]*processTreeNode, synthetic map[string]*processTreeNode, created map[uuid.UUID]*ent.Event, guid uuid.UUID, assetIDs []uuid.UUID, before time.Time) (uuid.UUID, error) {
	ev, ok := created[guid]
	if !ok {
		found, err := queryProcessCreations(ctx, db, []uuid.UUID{guid}, assetIDs, before)
		if err != nil {
			return uuid.Nil, err
		}
		ev = found[guid]
	}
	if ev == nil {
		// 没有进程事件（agent 启动前就在、启动事件已不在热表）：种子的告警事件可能带着父 GUID，接着往上走
		if n := nodes[guid]; n != nil {
			if parent, err := uuid.Parse(n.ParentID); err == nil {
				return parent, nil
			}
		}
		return uuid.Nil, nil
	}
	node := ensureProcNode(nodes, guid, ev, ev.Edges.Asset)
	if ev.ParentProcessGUID == nil || *ev.ParentProcessGUID == guid {
		// 库里没有父 GUID 时，如 raw 里有父进程名/PID 则补一个轻量祖先节点
		maybeAttachSyntheticParent(synthetic, node, ev.Raw)
		return uuid.Nil, nil
	}
	node.ParentID = ev.ParentProcessGUID.String()
	return *ev.ParentProcessGUID, nil
}

func isRecentNode(n *processTreeNode, minTs, maxTs time.Time) bool {
	if n == nil || n.StartedAt == nil {
		return false
	}
	return !n.StartedAt.Before(minTs.Add(-descendantWindowBefore)) && !n.StartedAt.After(maxTs.Add(descendantWindowAfter))
}

// creationRowsPerGUID 每个进程最多看几条 1007 事件：启动、退出之外通常没有别的
const creationRowsPerGUID = 4

// queryProcessCreations 批量查进程的创建事件：每个 GUID 取最早几条里第一条不是退出的，全是退出就取最早那条。
// 查过、确实没有事件的 GUID 记 nil；总行数撞上限时没轮到的 GUID 不进结果，留给调用方单独再查。
func queryProcessCreations(ctx context.Context, db *ent.Client, guids, assetIDs []uuid.UUID, before time.Time) (map[uuid.UUID]*ent.Event, error) {
	limit := len(guids) * creationRowsPerGUID * 2
	q := db.Event.Query().
		Where(entevent.ProcessGUIDIn(guids...), entevent.ClassUIDEQ(1007), entevent.TsLTE(before)).
		Order(ent.Asc(entevent.FieldTs)).
		WithAsset(func(aq *ent.AssetQuery) { aq.Select(entasset.FieldID, entasset.FieldHostname) }).
		Limit(limit)
	if len(assetIDs) > 0 {
		q = q.Where(entevent.AssetIDIn(assetIDs...))
	}
	rows, err := q.All(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[uuid.UUID]*ent.Event, len(guids))
	if len(rows) < limit {
		for _, g := range guids {
			out[g] = nil
		}
	}
	seen := map[uuid.UUID]int{}
	for _, ev := range rows {
		g := *ev.ProcessGUID
		if seen[g] >= creationRowsPerGUID {
			continue
		}
		seen[g]++
		if prev := out[g]; prev == nil || (isProcExitRaw(prev.Raw) && !isProcExitRaw(ev.Raw)) {
			out[g] = ev
		}
	}
	if len(rows) == limit {
		// 被截断的 GUID 可能只看到了退出事件，交回调用方单独查
		for g, ev := range out {
			if ev != nil && isProcExitRaw(ev.Raw) && seen[g] < creationRowsPerGUID {
				delete(out, g)
			}
		}
	}
	return out, nil
}

// enrichProcessActivity 统计 [from, to] 窗口内每个进程的关联事件数，并查 from 之后的退出事件。
// 树里必有 sshd、containerd-shim 这类长寿祖先，不限时间会扫遍全部分区。
func enrichProcessActivity(ctx context.Context, db *ent.Client, guids, assetIDs []uuid.UUID, from, to time.Time, nodes map[uuid.UUID]*processTreeNode) error {
	if len(guids) == 0 {
		return nil
	}
	var counts []struct {
		ProcessGUID uuid.UUID `json:"process_guid"`
		ClassUID    int       `json:"class_uid"`
		Count       int       `json:"count"`
	}
	cq := db.Event.Query().Where(entevent.ProcessGUIDIn(guids...), entevent.TsGTE(from), entevent.TsLTE(to))
	if len(assetIDs) > 0 {
		cq = cq.Where(entevent.AssetIDIn(assetIDs...))
	}
	if err := cq.GroupBy(entevent.FieldProcessGUID, entevent.FieldClassUID).Aggregate(ent.Count()).Scan(ctx, &counts); err != nil {
		return err
	}
	for _, c := range counts {
		n := nodes[c.ProcessGUID]
		if n == nil {
			continue
		}
		n.EventCount += c.Count
		switch c.ClassUID {
		case 1001:
			n.FileCount += c.Count
		case 4001:
			n.NetworkCount += c.Count
		case 4003:
			n.DNSCount += c.Count
		}
	}

	// 检查是否有退出事件（class_uid=1007, activity_id=2）
	eq := db.Event.Query().
		Where(entevent.ProcessGUIDIn(guids...), entevent.ClassUIDEQ(1007), entevent.TsGTE(from)).
		Order(ent.Desc(entevent.FieldTs)).
		Limit(len(guids) * 3)
	if len(assetIDs) > 0 {
		eq = eq.Where(entevent.AssetIDIn(assetIDs...))
	}
	procEvents, err := eq.All(ctx)
	if err != nil {
		return err
	}
	for _, ev := range procEvents {
		if ev.ProcessGUID == nil || !isProcExitRaw(ev.Raw) {
			continue
		}
		if n := nodes[*ev.ProcessGUID]; n != nil {
			n.Terminated = true
			if n.EndedAt == nil || ev.Ts.After(*n.EndedAt) {
				ts := ev.Ts
				n.EndedAt = &ts
			}
		}
	}
	return nil
}

func ensureProcNode(nodes map[uuid.UUID]*processTreeNode, guid uuid.UUID, ev *ent.Event, asset *ent.Asset) *processTreeNode {
	n, exists := nodes[guid]
	if !exists {
		n = &processTreeNode{ID: guid.String(), Name: "process"}
		nodes[guid] = n
	}
	if ev == nil {
		return n
	}
	if n.AssetID == "" && ev.AssetID != nil {
		n.AssetID = ev.AssetID.String()
	}
	if n.Hostname == "" && asset != nil {
		n.Hostname = asset.Hostname
	}
	if n.ParentID == "" && ev.ParentProcessGUID != nil && *ev.ParentProcessGUID != guid {
		n.ParentID = ev.ParentProcessGUID.String()
	}
	var p parsedProcRaw
	_ = json.Unmarshal(ev.Raw, &p)
	isCreation := ev.ClassUID == 1007 && p.ActivityID != 2
	// 启动时间只认创建事件；没见到创建事件前，告警、退出事件都可以补进程信息，但不冒充启动时间
	if isCreation || n.StartedAt == nil {
		if isCreation {
			ts := ev.Ts
			if n.StartedAt == nil || ts.Before(*n.StartedAt) {
				n.StartedAt = &ts
			}
		}
		if isCreation || n.Raw == nil {
			n.Raw = ev.Raw
		}
		if p.Process.Name != "" {
			n.Name = p.Process.Name
		} else if p.Process.File.Path != "" && n.Name == "process" {
			n.Name = baseNameOf(p.Process.File.Path)
		}
		if p.Process.File.Path != "" {
			n.Executable = p.Process.File.Path
		}
		if p.Process.PID > 0 {
			n.PID = p.Process.PID
		}
		if p.Process.ParentProcess.PID > 0 {
			n.PPID = p.Process.ParentProcess.PID
		}
		if p.Process.CmdLine != "" {
			n.CmdLine = p.Process.CmdLine
		}
		if len(p.Process.Args) > 0 {
			n.Args = p.Process.Args
		} else if len(n.Args) == 0 && n.CmdLine != "" {
			n.Args = splitCmdArgs(n.CmdLine)
		}
		if p.Process.User.Name != "" {
			n.Username = p.Process.User.Name
		} else if p.Actor.User.Name != "" && n.Username == "" {
			n.Username = p.Actor.User.Name
		} else if ev.Username != nil && *ev.Username != "" && n.Username == "" {
			n.Username = *ev.Username
		}
		if p.Container.Name != "" {
			n.Container = p.Container.Name
		} else if p.Container.UID != "" && n.Container == "" {
			n.Container = p.Container.UID
		}
	}
	return n
}

func maybeAttachSyntheticParent(synthetic map[string]*processTreeNode, child *processTreeNode, raw json.RawMessage) {
	var p parsedProcRaw
	if json.Unmarshal(raw, &p) != nil {
		return
	}
	name := p.Process.ParentProcess.Name
	if name == "" && p.Process.ParentProcess.File.Path != "" {
		name = baseNameOf(p.Process.ParentProcess.File.Path)
	}
	if name == "" && p.Process.ParentProcess.PID <= 0 {
		return
	}
	if name == "" {
		name = "process"
	}
	id := "parent:" + child.AssetID + ":" + name
	if p.Process.ParentProcess.PID > 0 {
		id += ":" + strconv.Itoa(p.Process.ParentProcess.PID)
	}
	if _, ok := synthetic[id]; !ok {
		synthetic[id] = &processTreeNode{
			ID:         id,
			AssetID:    child.AssetID,
			Hostname:   child.Hostname,
			Name:       name,
			Executable: p.Process.ParentProcess.File.Path,
			CmdLine:    p.Process.ParentProcess.CmdLine,
			Args:       splitCmdArgs(p.Process.ParentProcess.CmdLine),
			PID:        p.Process.ParentProcess.PID,
			Synthetic:  true,
		}
	}
	child.ParentID = id
}

func isProcExitRaw(raw json.RawMessage) bool {
	var p struct {
		ActivityID int `json:"activity_id"`
	}
	return json.Unmarshal(raw, &p) == nil && p.ActivityID == 2
}

func baseNameOf(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	if idx := strings.LastIndex(p, "/"); idx >= 0 && idx+1 < len(p) {
		return p[idx+1:]
	}
	return p
}

// splitCmdArgs 把命令行拆成参数切片用于结构化展示，支持单/双引号。
func splitCmdArgs(cmd string) []string {
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		return nil
	}
	var args []string
	var cur strings.Builder
	var quote byte
	inToken := false
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			} else if c == '\\' && quote == '"' && i+1 < len(cmd) {
				i++
				cur.WriteByte(cmd[i])
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			inToken = true
			continue
		}
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			if inToken {
				args = append(args, cur.String())
				cur.Reset()
				inToken = false
			}
			continue
		}
		cur.WriteByte(c)
		inToken = true
	}
	if inToken {
		args = append(args, cur.String())
	}
	return args
}
