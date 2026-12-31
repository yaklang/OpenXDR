package main

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"google.golang.org/grpc"

	"openxdr/server/ent"
	"openxdr/server/internal/agentchat"
	"openxdr/server/internal/aiconf"
	"openxdr/server/internal/aijob"
	"openxdr/server/internal/airuntime"
	"openxdr/server/internal/aiskills"
	"openxdr/server/internal/api"
	"openxdr/server/internal/assetmap"
	"openxdr/server/internal/assetretire"
	"openxdr/server/internal/attemptoutcome"
	"openxdr/server/internal/auditchain"
	"openxdr/server/internal/auth"
	"openxdr/server/internal/authentik"
	"openxdr/server/internal/authevents"
	"openxdr/server/internal/automation"
	"openxdr/server/internal/av"
	"openxdr/server/internal/beacon"
	"openxdr/server/internal/changerecords"
	"openxdr/server/internal/closurereview"
	"openxdr/server/internal/cluster"
	"openxdr/server/internal/commandgate"
	"openxdr/server/internal/commandreview"
	"openxdr/server/internal/connector"
	"openxdr/server/internal/containment"
	"openxdr/server/internal/correlate"
	"openxdr/server/internal/customrule"
	"openxdr/server/internal/decoy"
	"openxdr/server/internal/enroll"
	"openxdr/server/internal/eventarchive"
	"openxdr/server/internal/eventbus"
	"openxdr/server/internal/eventpart"
	"openxdr/server/internal/eventsearch"
	"openxdr/server/internal/feishuapproval"
	"openxdr/server/internal/findingreview"
	"openxdr/server/internal/findings"
	"openxdr/server/internal/flowinput"
	"openxdr/server/internal/fpstats"
	"openxdr/server/internal/grpcsvc"
	"openxdr/server/internal/hostimport"
	"openxdr/server/internal/identity"
	"openxdr/server/internal/identity/directory"
	"openxdr/server/internal/ingest"
	"openxdr/server/internal/integration"
	"openxdr/server/internal/intel"
	"openxdr/server/internal/ipdb"
	"openxdr/server/internal/janitor"
	"openxdr/server/internal/liveness"
	"openxdr/server/internal/maintenance"
	"openxdr/server/internal/modelroute"
	"openxdr/server/internal/notify"
	"openxdr/server/internal/queryrole"
	"openxdr/server/internal/questions"
	"openxdr/server/internal/realip"
	"openxdr/server/internal/repairpolicy"
	"openxdr/server/internal/report"
	"openxdr/server/internal/response"
	"openxdr/server/internal/runparam"
	"openxdr/server/internal/sandboxexec"
	"openxdr/server/internal/schedule"
	"openxdr/server/internal/selfwatch"
	"openxdr/server/internal/sigma"
	"openxdr/server/internal/sshkeys"
	"openxdr/server/internal/standingrules"
	"openxdr/server/internal/suppress"
	"openxdr/server/internal/suppressclose"
	"openxdr/server/internal/suppressreview"
	"openxdr/server/internal/suricata"
	"openxdr/server/internal/syslog"
	"openxdr/server/internal/telemetry"
	"openxdr/server/internal/telemetry/payload"
	"openxdr/server/internal/telemetry/upload"
	"openxdr/server/internal/temporal"
	"openxdr/server/internal/threatbook"
	"openxdr/server/internal/triage"
	"openxdr/server/internal/ueba"
	"openxdr/server/internal/vtlookup"
	"openxdr/server/internal/vuln"
	"openxdr/server/pb"
)

// version 构建版本，发版镜像经 -ldflags "-X main.version=<tag>" 注入；否则回退 OPENXDR_VERSION，再否则 dev。
var version = "dev"

// buildInfo 返回匿名遥测上报用的版本、构建类型与短提交（vcs.revision 前 7 位，无则空）。
func buildInfo() (ver, build, commit string) {
	ver = version
	if v := os.Getenv("OPENXDR_VERSION"); v != "" && ver == "dev" {
		ver = v
	}
	build = "dev"
	if ver != "dev" && ver != "" {
		build = "release"
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" && len(s.Value) >= 7 {
				commit = s.Value[:7]
				break
			}
		}
	}
	return ver, build, commit
}

func main() {
	configureLogging()
	// AI 与通知正文写给人看的时间按这个时区换算；证据本身一律是 UTC
	displayTZ, err := time.LoadLocation(getenv("DISPLAY_TZ", "Asia/Shanghai"))
	if err != nil {
		slog.Error("DISPLAY_TZ 不是有效时区", "err", err)
		os.Exit(1)
	}
	triage.SetDisplayLocation(displayTZ)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	dsn := getenv("DATABASE_URL", "postgres://openxdr:openxdr@localhost:5432/openxdr?sslmode=disable")
	db, client := openStore(ctx, dsn)
	defer client.Close()
	params := startRunParams(ctx, client)
	startDirectorySync(ctx, db, params)

	suppressions := suppress.New(client, time.Duration(getenvInt("SUPPRESSION_RELOAD_SECONDS", 30))*time.Second)
	credentialVault := loadCredentialVault()
	aiConf := newAIConf(client, credentialVault)
	conf := func() aiconf.Config { return aiConf.Get(ctx) }
	aiAlerts := notify.NewAIAlerts(db)
	aiRT, aiUsage := startAIRuntime(ctx, client, aiConf, aiAlerts)
	defer func() {
		cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = aiRT.Close(cctx)
		// 运行时与 Pi 会话都已收尾后再关闭用量队列，等落库协程读完，免得与 client.Close 并发。
		aiUsage.closeAndWait(10 * time.Second)
	}()
	skillMgr, skillErr := aiskills.New(ctx, client, aiRT, os.Getenv("NATS_URL"))
	if skillErr != nil {
		slog.Warn("初始化 AI 策略与 Skill 管理器失败，将跳过按需 Skill 加载", "err", skillErr)
	} else {
		defer func() {
			cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			skillMgr.Close(cctx)
		}()
	}
	outboundAllow := &integration.OutboundAllow{DB: client, Locked: os.Getenv("INTEGRATION_WEBHOOK_ALLOW")}
	intelStore, intelFeeds := startIntel(ctx, db, client, credentialVault, outboundAllow)
	// 确认风险后写 IOC 的策略与模糊哈希阈值：运行参数在控制台可调
	intel.ConfirmTTL = func() time.Duration { return params.Days("INTEL_CONFIRM_TTL_DAYS") }
	intel.ConfirmAIEnabled = func() bool { return params.Bool("INTEL_CONFIRM_AI_ENABLED") }
	intelStore.FuzzyThreshold = func() int { return params.Int("FUZZY_MATCH_THRESHOLD") }

	rulesPath := getenv("RULES_PATH", "../rules")
	rulesReload := time.Duration(getenvInt("RULES_RELOAD_SECONDS", 30)) * time.Second
	baseRules, temporalRules, err := loadDetectionRules(ctx, rulesPath, os.Getenv("TEMPORAL_RULES_PATH"), rulesReload)
	if err != nil {
		slog.Error("检测规则快照加载失败", "err", err)
		os.Exit(1)
	}
	rules, customRules := startCustomRules(ctx, client, baseRules, rulesReload)
	suppressions.SetRules(rules)
	if err := cluster.WithLock(ctx, db, "builtin-suppressions", func() error {
		n, syncErr := suppress.SyncBuiltins(ctx, client, rules, filepath.Join(rulesPath, "benign-chains"))
		if syncErr == nil && n > 0 {
			slog.Info("内置良性链已同步", "chains", n)
		}
		return syncErr
	}); err != nil {
		slog.Error("内置良性链同步失败", "err", err)
		os.Exit(1)
	}
	go suppressions.Run(ctx)
	if temporalRules != nil {
		// 过期候选清理与 RETENTION_DAYS 无关：它决定候选表规模，不删原始事件或证据
		go cluster.RunLeader(ctx, db, "temporal-candidates", func(ctx context.Context) {
			temporalRules.PruneLoop(ctx, db, 5*time.Minute)
		})
	}
	suppressionReviewer := startSuppressionReview(ctx, db, client, suppressions, rules, conf, aiRT)
	closureReviewer := closurereview.NewWithRuntime(client, aiRT, func() string { return conf().Model })
	closureReviewer.Rules = rules.Rules
	closureReviewer.Suppress = suppressions
	closureReviewer.Intel = intelStore
	startAnalytics(ctx, db, client, rules, suppressions, suppressionReviewer, aiRT, params, intelStore)

	// 研判与资产标注共用一个端点与模型，每次调用按当时的配置，用量按用途分开记
	llmFor := func(feature string) *triage.LLM { return newLLM(client, conf, feature) }
	assetEngine, ipDB := startAssetMap(ctx, db, client, llmFor, conf, aiRT, params)
	defer ipDB.Close()

	hub := response.NewHub(client, os.Getenv("RESPONSE_ENABLED") == "true")
	hub.Signer = commandSigner(hub.Enabled)
	hub.Uninstalled = func(ctx context.Context, cmd *ent.Command) { assetretire.Uninstalled(ctx, client, cmd, time.Now()) }
	allowlist := isolationAllowlist()
	trafficLookup := api.NewTraffic(client, credentialVault, outboundAllow, params)
	triageEngine := startTriage(ctx, db, client, rules, llmFor, aiRT, params, trafficLookup)
	// AI 判恶意后自动写入 IOC（受运行参数开关与 TTL 控制），改判良性时撤销；有变化立即重载情报库
	triageEngine.OnVerdict = func(vctx context.Context, incidentID uuid.UUID, _ json.RawMessage) {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(vctx), 10*time.Second)
		defer cancel()
		changed, err := intel.ApplyVerdict(ctx, client, incidentID)
		if err != nil {
			slog.Warn("AI 结论更新威胁情报失败", "incident", incidentID, "err", err)
			return
		}
		if changed {
			intelStore.Reload(ctx)
		}
	}
	if skillMgr != nil {
		triageEngine.GroupPolicy = skillMgr.GroupPolicy
	}
	notifySettings, webhook := startNotify(ctx, db, client, rules, func() bool { return triageEngine.Enabled(ctx) }, conf, params, aiAlerts)
	startMaintenance(ctx, db, client, hub, webhook.Send, params)
	containmentEngine, containmentConfig := startContainment(ctx, db, client, hub, allowlist, llmFor("containment"), aiRT, ipDB, webhook.Send, params, trafficLookup.Contacts)
	// 自身监控：平台节点的 agent 掉线；配了 SELFWATCH_PATRONI_URL（HA 部署）再盯 Patroni 动态配置
	go cluster.RunLeader(ctx, db, "selfwatch", (&selfwatch.Watch{
		DB: client, PatroniURL: os.Getenv("SELFWATCH_PATRONI_URL"), Interval: time.Minute,
	}).Run)
	startLiveness(ctx, db, client, webhook, params)
	startAutomation(ctx, db, client, webhook, params)

	dedupWindow := params.Minutes("ALERT_DEDUP_WINDOW_MINUTES")
	registry := prometheus.NewRegistry()
	registry.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		telemetry.NewCollectorHealth(db), telemetry.NewIntegrationQueue(db), integration.RateLimitedRequests,
		notify.NewHealthCollector(notifySettings))
	chainKey := startAuditChain(ctx, db, client, hub, registry)
	events, router, ingestMetrics := startEventBus(ctx, db, rules, temporalRules, suppressions, intelStore, dedupWindow, hub, registry)
	if router != nil {
		defer router.Close()
	}
	defer events.Close()
	syslogServer := startSyslog(ctx, client, events)
	startAuthentik(ctx, db, client, events)

	if err := cluster.WithLock(ctx, db, "bootstrap", func() error { return auth.Bootstrap(ctx, client) }); err != nil {
		slog.Error("初始化 admin 账号失败", "err", err)
		os.Exit(1)
	}

	httpAddr := getenv("HTTP_ADDR", ":8080")
	slog.Info("HTTP 启动", "addr", httpAddr)
	queryRoles := startQueryRoles(ctx, db, client, dsn)
	chat := startChat(ctx, db, client, rules, hub, webhook, conf, queryRoles, suppressionReviewer, aiRT, params)
	sshKeysSvc := &sshkeys.Service{
		DB: client, SQL: db, Suppress: suppressions, Gate: chat.Gate,
	}
	grpcServer, dists := startGRPC(db, client, hub, suppressions, events, sshKeysSvc, params)
	triageEngine.EndpointEvidence = chat.CollectEndpointEvidence
	chat.Triage = triageEngine
	chat.SkillManager = skillMgr
	if nodeRouter, rErr := airuntime.NewSessionNodeRouter(os.Getenv("NATS_URL"), aiRT.Accessor().NodeID()); rErr != nil {
		slog.Warn("初始化跨节点 AI 会话 NATS 路由器失败，降级单机本地直调", "err", rErr)
	} else {
		if hErr := nodeRouter.RegisterHandler(func(hCtx context.Context, req airuntime.NodeSessionRequest) (any, error) {
			return agentchat.HandleLocalNodeSession(hCtx, triageEngine, aiRT, req)
		}); hErr != nil {
			slog.Warn("注册跨节点 AI 会话处理器失败", "err", hErr)
		}
		chat.NodeRouter = nodeRouter
		defer nodeRouter.Close()
	}
	chat.ReviewFinding = (&findingreview.Reviewer{
		DB:      client,
		Runtime: aiRT,
	}).Review
	repair := &repairpolicy.Store{DB: client}
	chat.AuthorizeFindingRepair = repair.Authorize
	chat.RevalidateFindingRepair = repair.Revalidate
	chat.RecordFindingProbe = repair.RecordProbe
	chat.VerifyFindingRepair = repair.VerifyDisk
	chat.FindingRepairCapabilities = func(ctx context.Context, session *ent.AgentSession, f *ent.Finding, cmd, mount string) (findings.RepairCapabilities, error) {
		return repair.Capabilities(ctx, session.GroupID, session.ID, f, cmd, mount)
	}
	// 新登记草稿尚未插入，走草稿入口：能力查询核对组与资产归属后用草稿替换按 ID 回库重读。
	chat.FindingDraftRepairCapabilities = func(ctx context.Context, session *ent.AgentSession, f *ent.Finding, cmd, mount string) (findings.RepairCapabilities, error) {
		return repair.DraftCapabilities(ctx, session.GroupID, session.ID, f, cmd, mount)
	}
	// 待办计划写入事务内按锁定行与候选 Work 同事务求值，避免事务内外依赖与能力状态漂移。
	chat.FindingPlanCapabilitiesTx = func(ctx context.Context, db *ent.Client, session *ent.AgentSession, f *ent.Finding, cmd, mount string, _ bool) (findings.RepairCapabilities, error) {
		return repair.PlanCapabilities(ctx, db, session.GroupID, session.ID, f, cmd, mount)
	}
	chat.RefreshFindingWork = func(ctx context.Context, group uuid.UUID, now time.Time) error {
		return findings.RefreshWake(ctx, client, group, now, func(ctx context.Context, f *ent.Finding) (findings.RepairCapabilities, error) {
			return repair.Capabilities(ctx, group, uuid.Nil, f, "", "")
		})
	}
	chat.FindingRepairAvailable = func(ctx context.Context, session *ent.AgentSession, f *ent.Finding) (bool, error) {
		return repair.HasAssetGrant(ctx, session.GroupID, f.AssetID)
	}
	// 良性事件到期仅进入独立结案复核；没有当前证据提案或审计拒绝时继续保留。0 关闭到期扫描。
	// 到期复核与结案审计共用 closureReviewer，放进同一租约：两条路不会在不同节点为同一事件各调一次模型
	autoClose := params.Reloading([]string{"AUTO_CLOSE_BENIGN_DAYS"}, func() func(context.Context) {
		days := params.Int("AUTO_CLOSE_BENIGN_DAYS")
		if days <= 0 {
			return nil
		}
		return (&janitor.AutoClose{DB: client, Days: days, Interval: time.Hour, Review: closureReviewer.Review}).Run
	})
	go cluster.RunLeader(ctx, db, "closure-review", func(ctx context.Context) {
		var wg sync.WaitGroup
		wg.Go(func() { autoClose(ctx) })
		closureReviewer.Run(ctx)
		wg.Wait()
	})
	go cluster.RunLeader(ctx, db, "questions-renewal", func(ctx context.Context) { questions.Run(ctx, client) })
	go cluster.RunLeader(ctx, db, "triage", triageEngine.Run)
	scheduler := startScheduler(ctx, db, client, chat, conf, webhook, params)
	enrollSvc := loadEnroll(client, func() time.Duration { return params.Minutes("AGENT_SILENT_MINUTES") })
	routes := http.NewServeMux()
	routes.Handle("/api/settings/repair-policy", repair.Handler())
	routes.Handle("/api/settings/runparams", api.RunParams(client, params))
	feishu := &feishuapproval.Service{SQL: db, DB: client, Gate: chat.Gate, Vault: credentialVault, Fallback: webhook.Send}
	if containmentEngine != nil {
		feishu.Containment = containmentEngine
	}
	if err := cluster.WithLock(ctx, db, "feishu-schema", func() error { return feishu.EnsureSchema(ctx) }); err != nil {
		slog.Error("飞书审批初始化失败")
		os.Exit(1)
	}
	feishu.Register(routes)
	go cluster.RunLeader(ctx, db, "feishu-approval", feishu.Run)
	go cluster.RunLeader(ctx, db, "standing-rules", (&standingrules.Runner{
		DB:             client,
		Hub:            hub,
		Repair:         repair,
		Notify:         webhook.Later,
		NotifyApproval: feishuapproval.ApprovalNotifier(client, webhook.Send),
	}).Run)
	registerSQLRoutes(routes, db)
	routes.Handle("GET /api/trusted-sources/candidates", api.TrustedCandidates(client, db))
	routes.Handle("POST /api/intel/threatbook/lookup", api.ThreatBookLookup(client, &threatbook.Service{
		DB: db, Key: func(ctx context.Context) string { return aiConf.Get(ctx).ThreatBookKey },
		Quota: func() (int, int) { return params.Int("THREATBOOK_PER_MINUTE"), params.Int("THREATBOOK_PER_DAY") },
	}))
	routes.Handle("POST /api/intel/vt/lookup", api.VTFileLookup(client, &vtlookup.Service{
		DB: db, Key: func(ctx context.Context) string { return aiConf.Get(ctx).VTKey },
		Quota: func() (int, int) { return params.Int("VT_PER_MINUTE"), params.Int("VT_PER_DAY") },
	}))
	avRulesAPI := api.AVRules(client)
	routes.Handle("/api/av/rules", avRulesAPI)
	routes.Handle("/api/av/rules/", avRulesAPI)
	routes.Handle("GET /api/ingestion/syslog", api.SyslogStatus(syslogServer))
	routes.Handle("GET /api/notify/health", api.NotifyHealth(client, notifySettings))
	routes.Handle("GET /api/audit/chain", api.AuditChain(db, chainKey))
	routes.Handle("/api/custom-rules", api.CustomRules(client, rules, customRules))
	routes.Handle("/api/custom-rules/", api.CustomRules(client, rules, customRules))
	routes.Handle("PUT /api/rules/{id}/enabled", api.RuleToggle(client, rules, customRules))
	routes.Handle("/api/containments", api.Containments(client, hub, containmentEngine, containmentConfig))
	routes.Handle("/api/executors", api.Executors(client, hub, containmentEngine))
	routes.Handle("/api/executors/", api.Executors(client, hub, containmentEngine))
	routes.Handle("/api/gateways", api.Gateways(client, containmentEngine))
	routes.Handle("/api/gateways/", api.Gateways(client, containmentEngine))
	routes.Handle("/api/containments/", api.Containments(client, hub, containmentEngine, containmentConfig))
	deceptionStore := &decoy.Store{DB: client, EnvOn: os.Getenv("DECEPTION_ENABLED")}
	if err := deceptionStore.Validate(); err != nil {
		slog.Error("诱饵开关配置无效", "err", err)
		os.Exit(1)
	}
	ver, build, commit := buildInfo()
	slog.Info("服务端版本信息", "version", ver, "build", build, "commit", commit)
	telemetryStore := upload.NewStore(client, credentialVault, os.Getenv("TELEMETRY_ENDPOINT"), os.Getenv("TELEMETRY_DISABLED") == "true")
	telemetrySvc := upload.NewService(telemetryStore, db, upload.Sources{
		Version: ver, Build: build, Commit: commit, GoVersion: runtime.Version(), OS: runtime.GOOS, Arch: runtime.GOARCH,
		Deployment: payload.Deployment{
			Mode:        map[bool]string{true: "cluster", false: "standalone"}[os.Getenv("NATS_URL") != ""],
			QueueShards: getenvInt("QUEUE_SHARDS", 32),
		},
		AIConfig:           conf,
		Rules:              rules,
		NotifyTarget:       func(ctx context.Context) notify.Target { return notifySettings.Load(ctx) },
		ResponseEnabled:    hub.Enabled,
		ContainmentEnabled: containmentEngine != nil,
		ContainmentScope:   os.Getenv("CONTAINMENT_SCOPE"),
		ContainmentStatus: func(ctx context.Context) (containment.Status, error) {
			return containment.StatusOf(ctx, client, containmentEngine)
		},
		DecoyEnabled:   func(ctx context.Context) bool { return deceptionStore.Enabled(ctx) },
		RetentionDays:  func() int { return params.Int("RETENTION_DAYS") },
		ArchiveEnabled: os.Getenv("EVENT_ARCHIVE_READ") == "1" || os.Getenv("EVENT_ARCHIVE_DEDUP") == "1",
		Selfwatch:      true,
		Ingest: func() upload.IngestCounters {
			if ingestMetrics == nil {
				return upload.IngestCounters{}
			}
			p, d, dec, poi, proc, drop := ingestMetrics.IngestCounters()
			return upload.IngestCounters{Processed: p, Duplicates: d, FailedDecode: dec, FailedPoison: poi, FailedProcess: proc, DroppedEvents: drop}
		},
	})
	go cluster.RunLeader(ctx, db, "telemetry-upload", telemetrySvc.Run)
	registerHostRoutes(ctx, routes, db, client, rules, credentialVault, enrollSvc, conf, aiRT)
	registerSettingsRoutes(routes, db, client, credentialVault, notifySettings, webhook, aiConf, intelFeeds, enrollSvc, dists, deceptionStore)
	// 匿名遥测设置接口比 /api/settings/ 更具体，ServeMux 优先匹配；门槛同样是 admin
	telemetryAPI := api.Telemetry(client, telemetryStore, telemetrySvc)
	routes.Handle("/api/settings/telemetry", telemetryAPI)
	routes.Handle("/api/settings/telemetry/", telemetryAPI)
	// 冷归档读取默认关闭：EVENT_ARCHIVE_READ=1 才把连接交给 /api/events 与问 AI 入口，关着时行为与改动前一致
	archiveRead := archiveConn(ctx, db)
	registerAIRoutes(ctx, routes, client, archiveRead, llmFor, assetEngine, aiRT, params)
	// 产品对接与高级设置共用集成身份、出站策略和流量源。
	links := productLinks(trafficLookup, containmentEngine, hub, notifySettings, params)
	links.MapAdmin(routes)
	startIntegrationDelivery(ctx, client, credentialVault, outboundAllow)
	changeSyncer := &changerecords.Syncer{
		DB:       client,
		SQL:      db,
		Cipher:   api.ChangeTokenCipher(credentialVault),
		Interval: time.Duration(max(30, getenvInt("CHANGE_SYNC_INTERVAL_SECONDS", 300))) * time.Second,
	}
	go cluster.RunLeader(ctx, db, "change-records", changeSyncer.Run)
	changeRecordsAPI := api.ChangeRecords(client, credentialVault, changeSyncer)
	routes.Handle("/api/system-integrations/change-sources", changeRecordsAPI)
	routes.Handle("/api/system-integrations/change-sources/", changeRecordsAPI)
	routes.Handle("GET /api/assets/{id}/change-records", changeRecordsAPI)
	control := api.Control(client, webhook.Send)
	for _, path := range []string{"/api/facts", "/api/facts/", "/api/intents", "/api/intents/", "/api/standing-rules", "/api/standing-rules/", "/api/questions", "/api/questions/"} {
		routes.Handle(path, control)
	}
	sshKeysHandler := api.SSHKeys(client, sshKeysSvc)
	routes.Handle("/api/ssh-keys", sshKeysHandler)
	routes.Handle("/api/ssh-keys/", sshKeysHandler)
	coreHandler := api.HandlerWithTraffic(client, archiveRead, rules, hub, suppressions, intelStore, allowlist, api.MapTraffic(routes, trafficLookup), chat)
	routes.Handle("/api/deception/config", api.DeceptionConfig(client, deceptionStore))
	for _, p := range api.DeceptionManagementPaths {
		routes.Handle(p, api.GateDeception(deceptionStore, http.StatusNotFound, coreHandler))
	}
	routes.Handle("/", coreHandler)
	mux := publicMux(auth.Middleware(client, routes), db, client, registry, enrollSvc, dists, events, webhook.Send, deceptionStore, params, intelStore, links)
	// 经反向代理时还原客户端地址，登录退避与审计才按真人计
	trustedProxies, err := realip.Parse(os.Getenv("TRUSTED_PROXIES"))
	if err != nil {
		slog.Error("TRUSTED_PROXIES 配置无效", "err", err)
		os.Exit(1)
	}
	httpServer := &http.Server{Addr: httpAddr, Handler: realip.Middleware(trustedProxies, mux), ReadHeaderTimeout: 10 * time.Second}
	if err := api.StartDeceptionHost(ctx, client, os.Getenv("DYGK_CONTROL_SOCKET"), deceptionStore); err != nil {
		slog.Error("欺骗引擎控制通道启动失败", "err", err)
		os.Exit(1)
	}
	serveUntilDone(ctx, httpServer, chat, scheduler, grpcServer)
}

// leaderLeases 本文件里 cluster.RunLeader 的调用数（含按配置才启动的）：拿到租约的节点每个任务长期占一条连接。
// 增删单活任务时同步改，TestLeaderLeasesMatchMain 核对
const leaderLeases = 37

// openStore 连接数据库，在 schema 锁里建表并完成各模块的库结构迁移。
func openStore(ctx context.Context, dsn string) (*sql.DB, *ent.Client) {
	db, err := cluster.OpenDB(dsn)
	if err != nil {
		slog.Error("数据库连接失败", "err", err)
		os.Exit(1)
	}
	// 默认连接池 = 单活任务租约（单机或拿全租约的节点每个任务占一条）+ 事件队列分片（每片一个并发写入）+ 32 条给 API
	// 与各任务自己的查询，默认配置下是 99。原来固定 80，扣掉 35 条租约只剩 45 条，不够 32 个分片加上业务并发。
	// 单机 PostgreSQL 默认 max_connections=100 放得下；多节点时各节点上限之和不要超过数据库的 max_connections
	maxOpen := max(1, getenvInt("DB_MAX_OPEN_CONNS", leaderLeases+getenvInt("QUEUE_SHARDS", 32)+32))
	maxIdle := max(0, getenvInt("DB_MAX_IDLE_CONNS", 40))
	if maxIdle > maxOpen {
		maxIdle = maxOpen
	}
	db.SetMaxOpenConns(maxOpen)
	db.SetMaxIdleConns(maxIdle)
	db.SetConnMaxLifetime(envDuration("DB_CONN_MAX_LIFETIME", 30*time.Minute))
	client := ent.NewClient(ent.Driver(entsql.OpenDB(dialect.Postgres, db)))
	if err := cluster.WithLock(ctx, db, "schema", func() error { return migrateSchema(ctx, db, client) }); err != nil {
		slog.Error("集群处理状态初始化失败", "err", err)
		os.Exit(1)
	}
	return db, client
}

// migrateSchema 建表与各模块的库结构迁移，调用方须持有 schema 锁。
func migrateSchema(ctx context.Context, db *sql.DB, client *ent.Client) error {
	if err := eventpart.Migrate(ctx, client, db); err != nil {
		return err
	}
	eventsearch.Ensure(ctx, db)
	// 旧版 AI 免审批名单换成高风险名单；放在 schema 锁里，多节点同时启动只迁一次
	if err := commandgate.MigrateAllowToDeny(ctx, client); err != nil {
		return err
	}
	if err := commandgate.UpgradeDefaults(ctx, client); err != nil {
		return err
	}
	if err := standingrules.SeedBuiltins(ctx, client); err != nil {
		return err
	}
	if err := aijob.EnsureSchema(ctx, db); err != nil {
		return err
	}
	if err := response.EnsureVerificationSchema(ctx, db); err != nil {
		return err
	}
	if err := ingest.EnsureSchema(ctx, db); err != nil {
		return err
	}
	if err := upload.EnsureSchema(ctx, db); err != nil {
		return err
	}
	return authevents.EnsureRecordedSince(ctx, db, time.Now().UTC())
}

// startRunParams 运营参数：锁定的环境变量写错拒绝启动；先读一次控制台的值，后台任务再按它启动
func startRunParams(ctx context.Context, client *ent.Client) *runparam.Store {
	params, err := runparam.New(client)
	if err != nil {
		slog.Error("运行参数配置错误", "err", err)
		os.Exit(1)
	}
	if err := params.Refresh(ctx); err != nil {
		slog.Error("读取运行参数失败", "err", err)
		os.Exit(1)
	}
	go params.Run(ctx)
	return params
}

// startDirectorySync 目录来源登记、单活同步、运行记录清理与身份图增量更新。
func startDirectorySync(ctx context.Context, db *sql.DB, params *runparam.Store) {
	directoryJobs, err := directory.LoadConfig(os.Getenv("IDENTITY_SOURCES_JSON"), os.Getenv)
	if err != nil {
		slog.Error("目录同步配置无效", "err", err)
		os.Exit(1)
	}
	if err := directory.RegisterJobs(ctx, db, directoryJobs); err != nil {
		slog.Error("目录来源登记失败", "err", err)
		os.Exit(1)
	}
	if len(directoryJobs) > 0 {
		go cluster.RunLeader(ctx, db, "identity-directories", func(ctx context.Context) {
			directory.RunWorker(ctx, db, directoryJobs)
		})
	}
	go cluster.RunLeader(ctx, db, "identity-maintenance", params.Reloading([]string{"IDENTITY_RUN_RETENTION_DAYS"}, func() func(context.Context) {
		retention := params.Days("IDENTITY_RUN_RETENTION_DAYS")
		return func(ctx context.Context) { directory.RunMaintenance(ctx, db, retention) }
	}))
	// 身份图不依赖目录配置：本地账号与登录观察也要建图
	go cluster.RunLeader(ctx, db, "identity-graph", func(ctx context.Context) { identity.RunGraph(ctx, db) })
}

// startIntel 情报库定时重载与情报订阅。
func startIntel(ctx context.Context, db *sql.DB, client *ent.Client, vault *hostimport.Vault, allow *integration.OutboundAllow) (*intel.Store, *intel.Feeds) {
	intelStore := intel.New(client, time.Duration(getenvInt("INTEL_RELOAD_SECONDS", 30))*time.Second)
	go intelStore.Run(ctx)
	// 情报订阅：内置公开源与自定义源，控制台开关，单活定时拉取；落库后由 intelStore 下个重载周期生效。
	// 自定义源的出站与 Webhook 推送共用放行清单
	outbound := func(ctx context.Context) (*http.Transport, error) {
		policy, err := allow.Policy(ctx)
		return policy.Transport(), err
	}
	intelFeeds := &intel.Feeds{DB: db, Client: client, HTTP: &http.Client{}, Vault: vault, Outbound: outbound,
		Interval: time.Duration(getenvInt("INTEL_FEED_INTERVAL_HOURS", 6)) * time.Hour}
	go cluster.RunLeader(ctx, db, "intel-feeds", intelFeeds.Run)
	return intelStore, intelFeeds
}

// startAnalytics 关联、UEBA、外联心跳、保留期清理与自动结案等单活后台任务。
// 运营参数（窗口、阈值、开关）经 params 读取，控制台改了按新值重建对应的单活任务
func startAnalytics(ctx context.Context, db *sql.DB, client *ent.Client, rules sigma.Catalog, suppressions *suppress.Store, reviewer *suppressreview.Reviewer, aiRT *airuntime.Runtime, params *runparam.Store, intelStore *intel.Store) {
	go cluster.RunLeader(ctx, db, "correlate", params.Reloading([]string{"CORRELATE_WINDOW_MINUTES", "CORRELATE_MAX_GRAPH_NODES", "CORRELATE_RECUR_HOURS", "CORRELATE_RECUR_COARSE"}, func() func(context.Context) {
		return (&correlate.Engine{
			DB:            client,
			SQL:           db,
			Rules:         rules,
			Window:        params.Minutes("CORRELATE_WINDOW_MINUTES"),
			Interval:      time.Duration(getenvInt("CORRELATE_INTERVAL_SECONDS", 10)) * time.Second,
			MaxGraphNodes: params.Int("CORRELATE_MAX_GRAPH_NODES"),
			RecurSpan:     params.Hours("CORRELATE_RECUR_HOURS"),
			RecurCoarse:   params.Bool("CORRELATE_RECUR_COARSE"),
			Intel:         intelStore,
		}).Run
	}))

	// UEBA 首次出现：先学习后告警，学习期按资产从首次观测起算
	go cluster.RunLeader(ctx, db, "ueba", params.Reloading([]string{"UEBA_LEARNING_DAYS"}, func() func(context.Context) {
		return (&ueba.Engine{
			DB:             client,
			SQL:            db,
			Suppress:       suppressions,
			LearningPeriod: params.Days("UEBA_LEARNING_DAYS"),
			Interval:       time.Duration(getenvInt("UEBA_INTERVAL_SECONDS", 30)) * time.Second,
		}).Run
	}))

	// 外联心跳：新出现的规律公网外联。首次上线回放学习期内的历史只学不报。
	// 学习期与窗口仍走环境变量：事件冷归档的守卫按它们留足回放所需的历史
	go cluster.RunLeader(ctx, db, "beacon", params.Reloading([]string{"BEACON_ENABLED"}, func() func(context.Context) {
		if !params.Bool("BEACON_ENABLED") {
			return nil
		}
		return (&beacon.Engine{
			DB: client, SQL: db, Suppress: suppressions,
			LearningPeriod: time.Duration(getenvInt("BEACON_LEARNING_DAYS", 7)) * 24 * time.Hour,
			Window:         time.Duration(getenvInt("BEACON_WINDOW_HOURS", 12)) * time.Hour,
			Interval:       time.Duration(getenvInt("BEACON_INTERVAL_SECONDS", 300)) * time.Second,
		}).Run
	}))

	janitorEngine := &janitor.Janitor{
		SQL:       db,
		DB:        client,
		Interval:  time.Duration(getenvInt("RETENTION_INTERVAL_MINUTES", 60)) * time.Minute,
		AIRuntime: aiRT,
	}
	go cluster.RunLeader(ctx, db, "janitor", params.Reloading([]string{"RETENTION_DAYS", "TEMPORAL_GAP_RETENTION_DAYS"}, func() func(context.Context) {
		j := *janitorEngine
		j.Retention, j.GapRetention = params.Days("RETENTION_DAYS"), params.Days("TEMPORAL_GAP_RETENTION_DAYS")
		return j.Run
	}))
	// 多节点下每个节点持有自己的 SOLARIS_DATA_DIR，独立执行本机归档会话 TTL/LRU 回收
	go params.Reloading([]string{"SOLARIS_SESSION_MAX_MB"}, func() func(context.Context) {
		j := *janitorEngine
		j.SessionMaxBytes = int64(params.Int("SOLARIS_SESSION_MAX_MB")) * 1024 * 1024
		return j.RunLocalAISessionSweeper
	})(ctx)
	// 事件日分区预建与保留期退役无关：RETENTION_DAYS=0 也要按天建分区
	partitions := &eventpart.Maintainer{DB: db, Interval: time.Hour}
	go cluster.RunLeader(ctx, db, "event-partitions", partitions.Run)
	// 同一规则在同一主机上被人反复判误报，生成抑制草案交 AI 审计员评审；AI 反复研判良性的模式另出草案，只能由人批准；0 关闭
	fpKeys := []string{"FP_SUPPRESS_MIN_COUNT", "FP_SUPPRESS_MIN_RATIO", "FP_SUPPRESS_WINDOW_DAYS", "FP_SUPPRESS_DAYS", "FP_SUPPRESS_COOLDOWN_DAYS"}
	go cluster.RunLeader(ctx, db, "fp-stats", params.Reloading(fpKeys, func() func(context.Context) {
		minCount := params.Int("FP_SUPPRESS_MIN_COUNT")
		if minCount <= 0 {
			return nil
		}
		return (&fpstats.Stats{
			DB: client, MinCount: minCount, MinRatio: params.Int("FP_SUPPRESS_MIN_RATIO"),
			Window:   params.Days("FP_SUPPRESS_WINDOW_DAYS"),
			Days:     params.Int("FP_SUPPRESS_DAYS"),
			Cooldown: params.Days("FP_SUPPRESS_COOLDOWN_DAYS"),
			Interval: time.Duration(max(getenvInt("FP_SUPPRESS_INTERVAL_HOURS", 6), 1)) * time.Hour,
			Proposed: func(id uuid.UUID) { reviewer.Submit(ctx, id) },
		}).Run
	}))
	// 抑制生效后回头结案被它覆盖全部告警的未结案良性事件；0 关闭
	go cluster.RunLeader(ctx, db, "suppression-retro-close", params.Reloading([]string{"SUPPRESSION_RETRO_CLOSE_MINUTES"}, func() func(context.Context) {
		minutes := params.Int("SUPPRESSION_RETRO_CLOSE_MINUTES")
		if minutes <= 0 {
			return nil
		}
		return (&suppressclose.Closer{DB: client, Store: suppressions, Intel: intelStore, Interval: time.Duration(minutes) * time.Minute}).Run
	}))
	// 退役资产未结事件兜底结案：补收历史遗留或退役与关联竞态窗口内产生的纯退役资产事件
	go cluster.RunLeader(ctx, db, "asset-retire-close", (&assetretire.Closer{DB: client, Interval: time.Minute}).Run)
	// 认证失败族事件确定性未得手核验：静默满 ATTEMPT_QUIET_HOURS（默认 6 小时，0 关闭）无同源成功且全属公网来源则按 closed 结案，并归并公网入口加固待办
	attemptInterval := time.Duration(max(getenvInt("ATTEMPT_CHECK_SECONDS", 120), 10)) * time.Second
	go cluster.RunLeader(ctx, db, "attempt-outcome", params.Reloading([]string{"ATTEMPT_QUIET_HOURS"}, func() func(context.Context) {
		quiet := params.Hours("ATTEMPT_QUIET_HOURS")
		if quiet <= 0 {
			return nil
		}
		return (&attemptoutcome.Closer{DB: client, SQL: db, QuietWindow: quiet, Interval: attemptInterval,
			IntelStatus: intel.ApplyStatus, OnIntelChanged: func(ctx context.Context) { intelStore.Reload(ctx) }}).Run
	}))
}

// startSuppressionReview 抑制草案由 AI 审计员评审：草案生成时当场评审，单活循环兜底积压与重启。
// 有会话的用会话模型，没有的用 Pi 模型、再退到研判模型；都没配就留给组管理员
func startSuppressionReview(ctx context.Context, db *sql.DB, client *ent.Client, store *suppress.Store, rules sigma.Catalog, conf func() aiconf.Config, aiRT *airuntime.Runtime) *suppressreview.Reviewer {
	reviewer := suppressreview.NewWithRuntime(client, store, rules, aiRT,
		func() string { c := conf(); return cmp.Or(c.PiModel, c.Model) })
	go cluster.RunLeader(ctx, db, "suppression-review", reviewer.Run)
	return reviewer
}

// usageQueue 把 ai_usages 写库与 WatchStream 事件消费解耦，避免数据库短暂抖动拖慢监听循环并触发 slow-observer。
// 关闭后生产者的写入直接丢弃并告警，不会向已关闭的 channel 发送；超时停机先取消在途写入并等协程退出，避免与 client.Close 并发。
type usageQueue struct {
	mu           sync.Mutex
	closed       bool
	abandoned    bool
	ch           chan airuntime.UsageEvent
	done         chan struct{}
	abandon      chan struct{}
	cancelWorker context.CancelFunc
}

func newUsageQueue(record func(context.Context, airuntime.UsageEvent)) *usageQueue {
	workerCtx, cancelWorker := context.WithCancel(context.Background())
	q := &usageQueue{
		ch:           make(chan airuntime.UsageEvent, 256),
		done:         make(chan struct{}),
		abandon:      make(chan struct{}),
		cancelWorker: cancelWorker,
	}
	go func() {
		defer close(q.done)
		defer cancelWorker()
		dropped := 0
		for ev := range q.ch {
			select {
			case <-q.abandon:
				dropped++
				continue
			default:
			}
			record(workerCtx, ev)
		}
		if dropped > 0 {
			slog.Warn("退出时 AI 用量落库超时，剩余统计已丢弃", "dropped", dropped)
		}
	}()
	return q
}

func (q *usageQueue) push(ev airuntime.UsageEvent, feature string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		slog.Warn("AI 用量落库队列已关闭，丢弃本条统计", "feature", feature, "model", ev.Model)
		return
	}
	select {
	case q.ch <- ev:
	default:
		slog.Warn("AI 用量异步落库队列已满，丢弃本条统计以避免阻塞事件流", "feature", feature, "model", ev.Model)
	}
}

// closeAndWait 停止接收并等待落库协程排空，最多等 timeout；超时后取消在途写入并等待协程收敛再返回（幂等）。
func (q *usageQueue) closeAndWait(timeout time.Duration) {
	q.mu.Lock()
	if !q.closed {
		q.closed = true
		close(q.ch)
	}
	q.mu.Unlock()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-q.done:
		return
	case <-timer.C:
		q.mu.Lock()
		if !q.abandoned {
			q.abandoned = true
			close(q.abandon)
			q.cancelWorker()
		}
		q.mu.Unlock()
		slog.Warn("等待 AI 用量落库超时，取消在途写入并放弃剩余统计", "timeout", timeout)
		<-q.done
	}
}

// startAIRuntime 初始化 OpenXDR 进程内 Solaris 统一 AI 运行时，并接通控制台热更新与异步五维用量落库。
func startAIRuntime(ctx context.Context, client *ent.Client, aiConf *aiconf.Store, alerts *notify.AIAlerts) (*airuntime.Runtime, *usageQueue) {
	dataDir := getenv("SOLARIS_DATA_DIR", "./data/solaris")
	visionModel := strings.TrimSpace(os.Getenv("AI_VISION_MODEL"))
	usageQ := newUsageQueue(func(rctx context.Context, ev airuntime.UsageEvent) {
		aiconf.Record5DContext(rctx, client, cmp.Or(ev.Feature, ev.Purpose), ev.Model,
			int(ev.Input), int(ev.Output), int(ev.CacheRead), int(ev.CacheWrite), int(ev.Reasoning), int(ev.Calls))
	})

	// 输出上限字段默认 max_tokens（与旧研判一致）：SDK 自身默认的 max_completion_tokens 会被 DeepSeek 等接口静默忽略
	rt, err := airuntime.New(airuntime.Options{
		DataDir:          dataDir,
		NodeID:           os.Getenv("NODE_ID"),
		Config:           func(c context.Context) airuntime.Config { return aiConf.Get(c).RuntimeConfig() },
		OutputLimitField: strings.TrimSpace(getenv("AI_OUTPUT_LIMIT_FIELD", "max_tokens")),
		UseEnvProxy:      os.Getenv("AI_USE_ENV_PROXY") == "true" || os.Getenv("AI_USE_ENV_PROXY") == "1",
		ExtraModels: func(context.Context) []airuntime.ExtraModel {
			if visionModel == "" {
				return nil
			}
			return []airuntime.ExtraModel{{ModelID: visionModel}}
		},
		OnAvailability: alerts.Observe,
		OnUsage: func(ev airuntime.UsageEvent) {
			feat := cmp.Or(ev.Feature, ev.Purpose)
			// chat / task 的五维用量已由 agentchat 增量投影至 session_messages（供 piRows / topSessions / 组配额统计），
			// 不重复写入 ai_usages，避免 GET /api/settings/ai/usage 双重汇总。
			if feat == "chat" || feat == "task" {
				return
			}
			usageQ.push(ev, feat)
		},
	})
	if err != nil {
		slog.Error("初始化 Solaris AI 运行时失败", "err", err)
		os.Exit(1)
	}
	// 启动期集中装配研判与助手/任务的 Solaris Profile 与工具表，尽早暴露重名冲突并避免运行期多次触发 UpdateSurface。
	if err := triage.EnsureSolarisSurface(rt); err != nil {
		slog.Error("注册研判 Solaris 表面失败", "err", err)
		os.Exit(1)
	}
	if err := agentchat.EnsureSolarisSurface(rt); err != nil {
		slog.Error("注册助手与任务 Solaris 表面失败", "err", err)
		os.Exit(1)
	}
	aiConf.OnChange = func(aiconf.Config) {
		go func() {
			sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			if _, err := rt.SyncConfig(sctx); err != nil && !errors.Is(err, airuntime.ErrNotConfigured) {
				slog.Warn("控制台保存 AI 设置后热更新 Solaris 目录失败", "err", err)
			}
		}()
	}
	return rt, usageQ
}

// loadCredentialVault 主机凭据加密钥匙，未配置 HOST_CREDENTIAL_KEY 时为 nil。
func loadCredentialVault() *hostimport.Vault {
	key := os.Getenv("HOST_CREDENTIAL_KEY")
	if key == "" {
		return nil
	}
	credentialVault, err := hostimport.NewVault(key)
	if err != nil {
		slog.Error("凭据加密配置无效")
		os.Exit(1)
	}
	return credentialVault
}

// parseAIEnvInt 从首选及兼容环境变量中读取整数配置，格式错误或越界直接退出启动。
func parseAIEnvInt(names []string, def, minVal, maxVal int, zeroAsDefault bool) int {
	for _, name := range names {
		raw := strings.TrimSpace(os.Getenv(name))
		if raw == "" {
			continue
		}
		n, err := strconv.Atoi(raw)
		if err != nil {
			slog.Error("环境变量须为整数", "env", name, "value", raw)
			os.Exit(1)
		}
		if zeroAsDefault && n == 0 {
			return def
		}
		if n < minVal || n > maxVal {
			slog.Error("环境变量超出允许范围", "env", name, "value", n, "min", minVal, "max", maxVal)
			os.Exit(1)
		}
		return n
	}
	return def
}

// newAIConf AI 与外部情报查询配置：控制台保存的为准，环境变量是首次部署的默认值；密钥用主机凭据同一把钥匙加密落库
func newAIConf(client *ent.Client, credentialVault *hostimport.Vault) *aiconf.Store {
	contextWindow := parseAIEnvInt([]string{"AI_CONTEXT_WINDOW", "PI_CONTEXT_WINDOW"},
		aiconf.DefaultContextWindow, aiconf.MinContextWindow, aiconf.MaxContextWindow, true)
	maxOutputTokens := parseAIEnvInt([]string{"AI_MAX_OUTPUT_TOKENS", "PI_MAX_OUTPUT_TOKENS"},
		aiconf.DefaultMaxOutputTokens, 1, aiconf.MaxMaxOutputTokens, false)
	if maxOutputTokens < aiconf.MinMaxOutputTokens {
		// 旧部署可能配置了 PI_MAX_OUTPUT_TOKENS=4096；启动时向上夹紧而非直接退出，保障平滑升级
		slog.Warn("AI 默认最大输出低于下限，按最小值夹紧", "configured", maxOutputTokens, "effective", aiconf.MinMaxOutputTokens)
		maxOutputTokens = aiconf.MinMaxOutputTokens
	}
	if limit := aiconf.MaxOutputCap(contextWindow); maxOutputTokens > limit {
		// 旧部署常见：小窗口模型把 PI_CONTEXT_WINDOW 调小，编排里 PI_MAX_OUTPUT_TOKENS 仍是 32768
		slog.Warn("AI 默认最大输出超过上下文窗口的一半，按一半夹紧", "maxOutputTokens", maxOutputTokens, "contextWindow", contextWindow, "effective", limit)
	}
	requestTimeoutSeconds := parseAIEnvInt([]string{"AI_TIMEOUT_SECONDS"},
		aiconf.DefaultRequestTimeoutSeconds, aiconf.MinRequestTimeoutSeconds, aiconf.MaxRequestTimeoutSeconds, false)
	maxRetries := parseAIEnvInt([]string{"AI_MAX_RETRIES"},
		aiconf.DefaultMaxRetries, aiconf.MinMaxRetries, aiconf.MaxMaxRetries, false)
	taskMaxRunning := parseAIEnvInt([]string{"SCHEDULE_MAX_RUNNING"},
		aiconf.DefaultTaskMaxRunning, 0, aiconf.MaxTaskMaxRunning, false)

	return &aiconf.Store{DB: client, Vault: credentialVault, Default: aiconf.Config{
		BaseURL: getenv("AI_BASE_URL", "http://localhost:11434/v1"), Protocol: os.Getenv("AI_PROTOCOL"), APIKey: os.Getenv("AI_API_KEY"),
		Model: os.Getenv("AI_MODEL"), PiModel: os.Getenv("PI_MODEL"), ReasoningEffort: os.Getenv("AI_REASONING_EFFORT"),
		ContextWindow: contextWindow, MaxOutputTokens: maxOutputTokens,
		RequestTimeoutSeconds: requestTimeoutSeconds, MaxRetries: maxRetries, TaskMaxRunning: taskMaxRunning,
		ThreatBookKey: os.Getenv("THREATBOOK_API_KEY"),
		PTR:           getenv("IPINFO_PTR", "true") == "true", VTKey: os.Getenv("VT_API_KEY"), VTAlertMin: getenvInt("VT_ALERT_MIN_ENGINES", 3),
	}}
}

// newLLM 端点、模型、超时、最大输出与重试次数按调用当时的控制台配置取，用量记在 feature 名下。
func newLLM(client *ent.Client, conf func() aiconf.Config, feature string) *triage.LLM {
	l := triage.NewLLM("", "", "", 0)
	l.Endpoint = func() (string, string, string) { c := conf(); return c.BaseURL, c.Model, c.APIKey }
	l.RequestTimeout = func() time.Duration { return conf().EffectiveRequestTimeout() }
	l.MaxRetries = func() int { return conf().EffectiveMaxRetries() }
	l.MaxOutputTokens = func() int { return conf().EffectiveMaxOutputTokens() }
	l.FallbackModels = func() string { return conf().FallbackModels }
	l.FallbackEndpoints = func() []modelroute.Endpoint { return conf().Routes(false) }
	l.OnUsage = aiconf.Recorder(client, feature)
	return l
}

// startAssetMap 资产图谱与攻击面，以及公网目的地址的背景信息补全。
func startAssetMap(ctx context.Context, db *sql.DB, client *ent.Client, llmFor func(string) *triage.LLM, conf func() aiconf.Config, aiRT *airuntime.Runtime, params *runparam.Store) (*assetmap.Engine, *ipdb.DB) {
	// 资产图谱与攻击面：物化清单与依赖边始终运行；配置了研判与标注模型才做 AI 标注
	assetEngine := &assetmap.Engine{
		DB: client, SQL: db,
		Runtime:  aiRT,
		LLM:      llmFor("annotate"),
		Interval: time.Minute,
		Refresh:  func() time.Duration { return params.Hours("ASSET_ANNOTATE_REFRESH_HOURS") },
	}
	// 标注是后台批量调用：关掉 GLM 隐式思考、限住输出，耗时才稳定（实测 pve1 默认模式波动到 120 秒超时）
	assetEngine.LLM.NoThinking, assetEngine.LLM.MaxTokens = true, triage.ShortReplyTokens
	go cluster.RunLeader(ctx, db, "assetmap", assetEngine.Run)
	// 公网目的地址的背景信息：离线归属库（IPDB_DIR，本地查）放了库就查；反向解析默认开；
	// 配了 VirusTotal key 才查（会把外联的公网地址发给它）。开关与 key 每轮取。启动时先打开一次离线库，库缺失在日志里说明
	ipDB := &ipdb.DB{Dir: os.Getenv("IPDB_DIR")}
	ipDB.Refresh()
	ipEnricher := &assetmap.Enricher{
		DB: client, IPDB: ipDB, Settings: func() (bool, string, int) { c := conf(); return c.PTR, c.VTKey, c.VTAlertMin },
		Limits: func() (int, int, time.Duration) {
			return params.Int("VT_PER_MINUTE"), params.Int("VT_PER_DAY"), params.Days("IPINFO_TTL_DAYS")
		},
		Interval: time.Minute,
		HTTP:     &http.Client{Timeout: 15 * time.Second},
	}
	go cluster.RunLeader(ctx, db, "ipinfo", ipEnricher.Run)
	return assetEngine, ipDB
}

// startTriage 研判引擎：AI 带只读调查工具逐个研判 incident。结论驱动的处置在自主响应引擎里（containment/verdict.go）
func startTriage(ctx context.Context, db *sql.DB, client *ent.Client, rules sigma.Catalog, llmFor func(string) *triage.LLM, aiRT *airuntime.Runtime, params *runparam.Store, lookup triage.TrafficReader) *triage.Engine {
	return &triage.Engine{
		SkipIPIntelOnly:         intelIPAutoBlockEnabled(),
		DB:                      client,
		SQL:                     db,
		Traffic:                 lookup,
		Rules:                   rules,
		LLM:                     llmFor("triage"),
		Runtime:                 aiRT,
		SessionTTL:              func() time.Duration { return params.Days("SOLARIS_SESSION_TTL_DAYS") },
		EvidenceGateEnabled:     func() bool { return params.Bool("TRIAGE_COMPLETION_GATE") },
		EnrichmentEnabled:       func() bool { return params.Bool("TRIAGE_ASYNC_ENRICHMENT") },
		AdversarialCheckEnabled: func() bool { return params.Bool("TRIAGE_ADVERSARIAL_CHECK") },
		SharedDeviceNames:       func() bool { return params.Bool("DEVICE_NAMES_ACROSS_GROUPS") },
		Interval:                time.Duration(getenvInt("AI_INTERVAL_SECONDS", 30)) * time.Second,
		Cooldown:                func() time.Duration { return params.Minutes("AI_RETRIAGE_COOLDOWN_MINUTES") },
		ExternalPerHour:         func() int { return params.Int("CONNECTOR_TRIAGE_PER_HOUR") },
	}
}

func intelIPAutoBlockEnabled() bool {
	return os.Getenv("RESPONSE_ENABLED") == "true" && os.Getenv("CONTAINMENT_AUTO_BLOCK_INTEL_IP") == "true"
}

// startAuditChain 审计防篡改：有指令签名私钥才启用（链密钥由它派生，不在库里）。返回链密钥，没启用为 nil
func startAuditChain(ctx context.Context, db *sql.DB, client *ent.Client, hub *response.Hub, registry *prometheus.Registry) []byte {
	if hub.Signer == nil {
		slog.Warn("未配置 COMMAND_SIGNING_KEY_FILE，审计链不启用")
		return nil
	}
	key := auditchain.Key(hub.Signer)
	go cluster.RunLeader(ctx, db, "auditchain", (&auditchain.Sealer{SQL: db, DB: client, Key: key, Interval: 5 * time.Second}).Run)
	registry.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "openxdr_audit_sealed_seq",
		Help: "审计链已封存的最大编号；存在集群外的监控里，倒退说明尾部审计被删",
	}, func() float64 {
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		return auditchain.SealedSeq(ctx, db)
	}))
	return key
}

// startCustomRules 控制台自定义规则叠在规则目录之上；各节点都要加载，读库失败先只用规则目录
func startCustomRules(ctx context.Context, client *ent.Client, base sigma.Catalog, interval time.Duration) (*sigma.Overlay, *customrule.Loader) {
	overlay := &sigma.Overlay{Base: base}
	loader := &customrule.Loader{DB: client, Rules: overlay}
	if err := loader.Reload(ctx); err != nil {
		slog.Error("读取自定义规则失败，先只用规则目录", "err", err)
	}
	go loader.Run(ctx, interval)
	return overlay, loader
}

// startContainment 自主响应：确定性信号命中后按角色与处置等级直接遏制。开关与范围在控制台改，
// CONTAINMENT_ENABLED / CONTAINMENT_SCOPE 设了就是锁定值；仍受 RESPONSE_ENABLED 约束
func startContainment(ctx context.Context, db *sql.DB, client *ent.Client, hub *response.Hub, allowlist []string, llm *triage.LLM, aiRT *airuntime.Runtime, ipDB *ipdb.DB,
	notify func(ctx context.Context, title, text, path string) error, params *runparam.Store, contacts containment.ContactLookup) (*containment.Engine, *containment.Store) {
	store := &containment.Store{DB: client, EnvOn: os.Getenv("CONTAINMENT_ENABLED"), EnvScope: os.Getenv("CONTAINMENT_SCOPE")}
	if err := store.Validate(); err != nil {
		slog.Error("自主响应配置错误", "err", err)
		os.Exit(1)
	}
	executors := os.Getenv("EXECUTOR_RESPONSE_ENABLED")
	if executors != "" && executors != "true" && executors != "false" {
		slog.Error("EXECUTOR_RESPONSE_ENABLED 只能是 true 或 false")
		os.Exit(1)
	}
	if !hub.Enabled {
		if executors == "true" {
			slog.Warn("EXECUTOR_RESPONSE_ENABLED 需要 RESPONSE_ENABLED=true，外部执行器不启用")
		}
		if store.EnvOn == "true" {
			slog.Warn("CONTAINMENT_ENABLED 需要 RESPONSE_ENABLED=true，自主响应不启动")
		}
		go cluster.RunLeader(ctx, db, "command-verification", func(ctx context.Context) {
			response.RunAutoVerification(ctx, db, 30*time.Second)
		})
		return nil, store
	}
	engine := &containment.Engine{
		IPDB: ipDB,
		DB:   client, SQL: db, Hub: hub, AllowEndpoints: allowlist, Config: store,
		TTL:        func() time.Duration { return params.Hours("CONTAINMENT_TTL_HOURS") },
		MaxPerHour: func() int { return params.Int("CONTAINMENT_MAX_PER_HOUR") },
		Interval:   5 * time.Second,
		Runtime:    aiRT,
		LLM:        llm,
		// 研判结论：恶意且高置信度默认自动处置（AUTO_RESPONSE_ENABLED=false 改为全部等批准），可疑的提出处置等批准
		Verdicts: func() containment.VerdictPolicy {
			return containment.VerdictPolicy{
				Auto:              params.Bool("AUTO_RESPONSE_ENABLED"),
				AutoConfidence:    params.Int("AUTO_RESPONSE_MIN_CONFIDENCE"),
				ProposeConfidence: params.Int("RESPONSE_PROPOSE_MIN_CONFIDENCE"),
				ProposalTTL:       params.Hours("RESPONSE_PROPOSAL_TTL_HOURS"),
				Exempt:            hostSet(params.Get("AUTO_RESPONSE_EXEMPT")),
			}
		},
		Notify:   notify,
		Contacts: contacts,
		// SSO 账号停用：配了 Authentik 处置令牌才有；AUTHENTIK_PROTECTED 里的账号与超级管理员、服务账号永远不停用
		SSO: authentikAccounts(),
		// 边界网关：公网地址的封锁在这些主机上一并执行（逗号分隔的主机名，不配就不启用）
		RequireBlockApproval:     true,
		AutoBlockIntelIP:         intelIPAutoBlockEnabled(),
		IntelIPMaxPerHour:        getenvInt("CONTAINMENT_INTEL_IP_MAX_PER_HOUR", 10),
		IntelIPIncludeProduction: os.Getenv("CONTAINMENT_INTEL_IP_INCLUDE_PRODUCTION") == "true",
		EdgeHosts: func() []string {
			return strings.FieldsFunc(params.Get("CONTAINMENT_EDGE_HOSTS"), func(r rune) bool { return r == ',' || r == ' ' })
		},
	}
	engine.ExecutorsEnabled = executors == "true"
	if skipped := unprotected(allowlist); engine.ExecutorsEnabled && len(skipped) > 0 {
		slog.Warn("ISOLATION_ALLOW 里不是数字 IP 的条目不能防止平台自身地址在 WAF 上被封，请补上对应的数字 IP", "entries", skipped)
	}
	if engine.ExecutorsEnabled && os.Getenv("TRUSTED_PROXIES") == "" {
		slog.Warn("未配置 TRUSTED_PROXIES：控制台前面若有反向代理，登录地址记的是代理的，平台用户自己的公网地址就不能自动避免在 WAF 上被封")
	}
	go cluster.RunLeader(ctx, db, "containment", engine.Run)
	go cluster.RunLeader(ctx, db, "waf-block-review", engine.RunBlockReviews)
	go cluster.RunLeader(ctx, db, "gateway-block-verify", engine.RunVerify)
	return engine, store
}

// startNotify 推送目标以控制台保存的为准，环境变量只是首次部署的默认值
func startNotify(ctx context.Context, db *sql.DB, client *ent.Client, rules sigma.Catalog, waitTriage func() bool, conf func() aiconf.Config, params *runparam.Store, aiAlerts *notify.AIAlerts) (*notify.Settings, *notify.Webhook) {
	notifySettings := &notify.Settings{DB: client, SQL: db, Default: notify.Target{
		URL:         os.Getenv("WEBHOOK_URL"),
		Format:      getenv("WEBHOOK_FORMAT", "generic"),
		LinkBase:    os.Getenv("WEBHOOK_LINK_BASE"),
		MinSeverity: int16(getenvInt("WEBHOOK_MIN_SEVERITY", 0)),
	}}
	webhook := &notify.Webhook{Settings: notifySettings}
	notifier := &notify.Notifier{
		DB:         client,
		Settings:   notifySettings,
		Interval:   time.Duration(getenvInt("WEBHOOK_INTERVAL_SECONDS", 30)) * time.Second,
		WaitTriage: waitTriage,
		AIAlerts:   aiAlerts,
		DisplayTZ:  triage.DisplayLocation,
		Rules:      rules,
		// 等研判结论的上限没设（0）就跟着模型超时走：调大模型超时的部署不用再记着改这个
		MaxTriageWait: func() time.Duration {
			if d := params.Minutes("NOTIFY_TRIAGE_WAIT_MINUTES"); d > 0 {
				return d
			}
			return time.Duration(max(30, 2*conf().EffectiveRequestTimeoutSeconds()/60)) * time.Minute
		},
	}
	go aiAlerts.Run(ctx, webhook)
	go cluster.RunLeader(ctx, db, "notify", func(ctx context.Context) {
		go aiAlerts.WatchUsage(ctx, triage.DisplayLocation, func() (int, int) {
			return params.Int("AI_USAGE_SPIKE_MULTIPLE"), params.Int("AI_USAGE_SPIKE_MIN_TOKENS")
		})
		notifier.Run(ctx)
	})
	return notifySettings, webhook
}

// startLiveness 采集端静默与丢事件告警。
func startLiveness(ctx context.Context, db *sql.DB, client *ent.Client, webhook *notify.Webhook, params *runparam.Store) {
	go cluster.RunLeader(ctx, db, "liveness", params.Reloading([]string{"AGENT_SILENT_MINUTES", "COLLECTOR_DROP_ALERT"}, func() func(context.Context) {
		return (&liveness.Watcher{
			DB: client, Notify: webhook.Send,
			SilentAfter: params.Minutes("AGENT_SILENT_MINUTES"),
			Interval:    time.Minute,
			DropAlert:   params.Int("COLLECTOR_DROP_ALERT"),
		}).Run
	}))
}

// startAutomation 运维自动化的自动识别。最少登录天数超过观察窗口时按窗口算；
// 总开关关掉时仍收集登录、按结论停用已识别的条目并通知
func startAutomation(ctx context.Context, db *sql.DB, client *ent.Client, webhook *notify.Webhook, params *runparam.Store) {
	keys := []string{"AUTOMATION_AUTO_ENABLED", "AUTOMATION_AUTO_WINDOW_DAYS", "AUTOMATION_AUTO_MIN_DAYS",
		"AUTOMATION_AUTO_MIN_LOGINS", "AUTOMATION_AUTO_AI_BENIGN", "AUTOMATION_AUTO_TTL_DAYS"}
	config := func() automation.Config {
		c := automation.Config{
			Enabled:    params.Bool("AUTOMATION_AUTO_ENABLED"),
			WindowDays: params.Int("AUTOMATION_AUTO_WINDOW_DAYS"),
			MinDays:    params.Int("AUTOMATION_AUTO_MIN_DAYS"),
			MinLogins:  params.Int("AUTOMATION_AUTO_MIN_LOGINS"),
			AIBenign:   params.Int("AUTOMATION_AUTO_AI_BENIGN"),
			TTLDays:    params.Int("AUTOMATION_AUTO_TTL_DAYS"),
		}
		c.MinDays = min(c.MinDays, c.WindowDays)
		return c
	}
	automation.Configure(config)
	interval := getenvInt("AUTOMATION_AUTO_INTERVAL_SECONDS", 300)
	if interval <= 0 {
		interval = 300
	}
	go cluster.RunLeader(ctx, db, "automation", params.Reloading(keys, func() func(context.Context) {
		return (&automation.Auto{
			DB: client, SQL: db, Notify: webhook.Send, Config: config(),
			Interval: time.Duration(interval) * time.Second,
		}).Run
	}))
}

// startEventBus 事件处理管道：配了 NATS_URL 走 JetStream 持久队列并挂上跨节点指令路由，
// 否则单机直连，返回的 router 为 nil；metrics 供匿名遥测读取进程内摄入计数。
func startEventBus(ctx context.Context, db *sql.DB, rules sigma.Catalog, temporalRules *temporal.Store, suppressions *suppress.Store, intelStore *intel.Store, dedupWindow time.Duration, hub *response.Hub, registry *prometheus.Registry) (eventbus.Bus, *response.NATSRouter, *telemetry.Metrics) {
	metrics := telemetry.New(registry)
	// ingest 用可选接口记整批耗时，漏实现只会静默失效，在接线处钉死
	var _ interface{ Batch(int, time.Duration) } = metrics
	processor := &ingest.Processor{
		DB: db, Rules: rules, Temporal: temporalRules, Suppress: suppressions, Intel: intelStore,
		DedupWindow: dedupWindow, Metrics: metrics,
	}
	// 冷归档重传判重默认关闭：EVENT_ARCHIVE_DEDUP=1 才接上，不设时 Processor.Archive 为 nil，
	// 接入路径一行代码都不多跑。与 EVENT_ARCHIVE_READ 相互独立（一个管读接口、一个管接入），
	// 但只要用 eventarchive swap 切走过分区，这里就必须为 1，否则重放的老事件会重新入库、
	// 重复告警——见 documentation/07-platform/archive.md。
	if getenv("EVENT_ARCHIVE_DEDUP", "") == "1" {
		archive := ingest.NewCachedArchive(archiveDedup{db: db})
		processor.Archive = archive
		// ingest 用可选接口探测计数器，漏实现不会报错、只会静默失效，所以在接线的位置钉死它。
		var _ interface{ ArchiveFailOpen(string) } = (*telemetry.Metrics)(nil)
		// 启动时探一次边界：把边界写进启动日志，也让第一个事件就吃到缓存。
		// 冷层不可用不影响 server 起来，按 fail-open（没有归档）运行并如实告警。
		last, ok, err := archive.ArchiveBoundary(ctx)
		switch {
		case err != nil:
			slog.Warn("冷归档重传判重已启用，但读不到归档边界，本次按没有归档运行（fail-open）", "err", err)
		case ok:
			slog.Info("冷归档重传判重已启用", "boundary", last, "cache_ttl", ingest.DefaultArchiveBoundaryTTL)
		default:
			slog.Info("冷归档重传判重已启用，当前冷归档为空")
		}
	}
	var events eventbus.Bus = eventbus.NewDirect(processor, metrics)
	hostname, _ := os.Hostname()
	instance := eventbus.InstanceName(hostname, os.Getpid())
	natsURL := os.Getenv("NATS_URL")
	if natsURL == "" {
		slog.Warn("NATS_URL 未配置，事件使用单机直连模式")
		return events, nil, metrics
	}
	queued, err := eventbus.NewJetStream(natsURL,
		instance, getenvInt("QUEUE_SHARDS", 32), getenvInt("QUEUE_REPLICAS", 1),
		int64(getenvInt("QUEUE_MAX_BYTES_GB", eventbus.DefaultMaxBytesGB))*1024*1024*1024,
		time.Duration(getenvInt("QUEUE_MAX_AGE_HOURS", 0))*time.Hour, processor, metrics, getenvInt("QUEUE_BATCH_SIZE", 1))
	if err != nil {
		slog.Error("JetStream 初始化失败", "err", err)
		os.Exit(1)
	}
	router, routeErr := response.NewNATSRouter(natsURL, instance)
	if routeErr != nil {
		slog.Error("跨节点指令路由初始化失败", "err", routeErr)
		os.Exit(1)
	}
	hub.Router = router
	slog.Info("事件队列已启用", "url", natsURL, "shards", getenvInt("QUEUE_SHARDS", 32), "batch_size", queued.BatchSize())
	return queued, router, metrics
}

// authentikAPI Authentik 处置用的客户端：实例地址与最小权限令牌都配了才有（查看事件、查看与修改用户）
func authentikAPI() *authentik.Client {
	base, token := os.Getenv("AUTHENTIK_URL"), os.Getenv("AUTHENTIK_RESPONSE_TOKEN")
	if base == "" || token == "" || !strings.HasPrefix(base, "https://") {
		return nil
	}
	return &authentik.Client{BaseURL: base, Token: token}
}

func authentikAccounts() containment.SSOAccounts {
	api := authentikAPI()
	if api == nil {
		return nil
	}
	return &authentik.Accounts{API: api, Protected: hostSet(os.Getenv("AUTHENTIK_PROTECTED"))}
}

// startAuthentik 把 SSO 登录事件接进检测管线：挂在运行 Authentik 的资产（AUTHENTIK_ASSET）上
func startAuthentik(ctx context.Context, db *sql.DB, client *ent.Client, events eventbus.Bus) {
	api, host := authentikAPI(), os.Getenv("AUTHENTIK_ASSET")
	if api == nil || host == "" {
		return
	}
	if events == nil {
		slog.Warn("Authentik 登录事件需要事件总线（NATS），不接入")
		return
	}
	p := &authentik.Poller{API: api, DB: client, SQL: db, Events: events, Host: host, Interval: 30 * time.Second}
	go cluster.RunLeader(ctx, db, "authentik-events", p.Run)
}

// startMaintenance 夜间维护：MAINTENANCE_WINDOW（如 02:00-05:00）非空才执行，见 internal/maintenance。
// 窗口、时区与排除主机是运行参数，控制台改了按新值重建任务；进行中的状态存库，重建后接着走
func startMaintenance(ctx context.Context, db *sql.DB, client *ent.Client, hub *response.Hub, notify func(ctx context.Context, title, text, path string) error, params *runparam.Store) {
	if !hub.Enabled {
		if params.Get("MAINTENANCE_WINDOW") != "" {
			slog.Warn("夜间维护需要 RESPONSE_ENABLED=true，不启动")
		}
		return
	}
	// 重启平台节点前交出数据库主节点：配了 Patroni 管理密码才做，否则主节点直接重启会让平台中断几分钟
	var patroni *maintenance.Patroni
	if pw := os.Getenv("PATRONI_RESTAPI_PASSWORD"); pw != "" {
		patroni = &maintenance.Patroni{Port: 8008, User: getenv("MAINTENANCE_PATRONI_USER", "patroni-admin"), Password: pw}
	}
	config := func() (*maintenance.Config, error) {
		window := params.Get("MAINTENANCE_WINDOW")
		if window == "" {
			return nil, nil
		}
		start, end, err := maintenance.ParseWindow(window)
		if err != nil {
			return nil, err
		}
		loc, err := time.LoadLocation(params.Get("MAINTENANCE_TZ"))
		if err != nil {
			return nil, err
		}
		return &maintenance.Config{Start: start, End: end, Location: loc, Exclude: hostSet(params.Get("MAINTENANCE_EXCLUDE")), Patroni: patroni}, nil
	}
	if cfg, err := config(); err != nil {
		slog.Error("夜间维护配置错误", "err", err)
		os.Exit(1)
	} else if cfg != nil && patroni == nil {
		slog.Warn("未配置 PATRONI_RESTAPI_PASSWORD，夜间维护重启平台节点前不会交出数据库主节点")
	}
	api.Maintenance = func() *maintenance.Config {
		cfg, _ := config()
		return cfg
	}
	go cluster.RunLeader(ctx, db, "maintenance", params.Reloading([]string{"MAINTENANCE_WINDOW", "MAINTENANCE_TZ", "MAINTENANCE_EXCLUDE"}, func() func(context.Context) {
		cfg, err := config()
		if err != nil {
			slog.Error("夜间维护配置错误，本次不执行", "err", err)
		}
		if cfg == nil {
			return nil
		}
		return (&maintenance.Runner{DB: client, SQL: db, Hub: hub, Notify: notify, Config: *cfg}).Run
	}))
}

// startSyslog syslog 接入，与采集端共用同一事件管道。
func startSyslog(ctx context.Context, client *ent.Client, events eventbus.Bus) *syslog.Server {
	relays, err := syslog.ParseRelays(os.Getenv("SYSLOG_TRUSTED_RELAYS"))
	if err != nil {
		slog.Error("SYSLOG_TRUSTED_RELAYS 无效，应为逗号分隔的 IP 或 CIDR", "err", err)
		os.Exit(1)
	}
	receiver := &syslog.Server{
		DB:            client,
		Addr:          os.Getenv("SYSLOG_ADDR"),
		Events:        events,
		TrustedRelays: relays,
	}
	go receiver.Run(ctx)
	return receiver
}

// startGRPC 监听 agent 与 sensor 接入，返回 gRPC 服务与采集端安装包目录。
func startGRPC(db *sql.DB, client *ent.Client, hub *response.Hub, suppressions *suppress.Store, events eventbus.Bus, sshKeysSvc *sshkeys.Service, params *runparam.Store) (*grpc.Server, enroll.Dists) {
	grpcAddr := getenv("GRPC_ADDR", ":8081")
	lis, err := net.Listen("tcp", grpcAddr)
	if err != nil {
		slog.Error("gRPC 监听失败", "err", err)
		os.Exit(1)
	}
	tlsOpts, mtls, err := grpcsvc.ServerOptions()
	if err != nil {
		slog.Error("TLS 配置无效", "err", err)
		os.Exit(1)
	}
	if !mtls {
		slog.Warn("gRPC 未启用 mTLS，采集端通信为明文，仅适合本机调试")
	}
	// 证书用途核对在所有 RPC 之前：探针证书进不了 agent 通道，反之亦然
	grpcServer := grpc.NewServer(append(tlsOpts, grpcsvc.Interceptors(client)...)...)
	// 采集端安装包：一键接入从这里下载，在线 agent / sensor 也按这里的版本自动升级（AGENT_AUTO_UPGRADE=false 都关闭）
	dists := enroll.NewDists(os.Getenv("AGENT_DIST_DIR"))
	autoUpgrade := func() bool { return params.Bool("AGENT_AUTO_UPGRADE") }
	pb.RegisterAgentServiceServer(grpcServer, &grpcsvc.Server{
		DB:          client,
		SQL:         db,
		Hub:         hub,
		Suppress:    suppressions,
		Events:      events,
		Dist:        dists.Agent,
		AutoUpgrade: autoUpgrade,
		SSHKeys:     sshKeysSvc,
	})
	pb.RegisterSensorServiceServer(grpcServer, &grpcsvc.SensorServer{
		DB:          client,
		Events:      events,
		Dist:        dists.Sensor,
		AutoUpgrade: autoUpgrade,
	})
	go func() {
		slog.Info("gRPC 启动", "addr", grpcAddr)
		if err := grpcServer.Serve(lis); err != nil {
			slog.Error("gRPC 退出", "err", err)
			os.Exit(1)
		}
	}()
	return grpcServer, dists
}

// startQueryRoles 组查询身份：手工配置的优先，其余由平台账号自动开通（需 CREATEROLE）
func startQueryRoles(ctx context.Context, db *sql.DB, client *ent.Client, dsn string) *queryrole.Provisioner {
	queryURLs := map[uuid.UUID]string{}
	if raw := os.Getenv("PI_QUERY_DATABASE_URLS"); raw != "" {
		if err := json.Unmarshal([]byte(raw), &queryURLs); err != nil {
			slog.Error("PI_QUERY_DATABASE_URLS 必须是组 UUID 到只读 DSN 的 JSON 对象")
			os.Exit(1)
		}
	}
	queryRoles := &queryrole.Provisioner{DB: db, Client: client, BaseDSN: dsn, Static: queryURLs}
	go func() {
		queryRoles.Reconcile(ctx)
		if err := queryrole.DropDryRun(ctx, db); err != nil {
			slog.Error("删除遗留 dry_run 列失败，多半是仍有视图引用 commands.dry_run：手工开通的组视图需按新版 deploy/pi-query/group-views.sql 重建，其他手工视图需去掉该列，然后重启 server；在此之前该列只是不再被读取", "err", err)
		}
	}()
	return queryRoles
}

// newSandboxExec 配了 SANDBOX_URL 时连接反转后的离线断网沙箱（POST /exec，--network=none、零凭据），
// 作为 Solaris 延迟加载工具 sandbox_exec 按需调用；未配置时不启用该工具。
func newSandboxExec() *sandboxexec.Client {
	url := os.Getenv("SANDBOX_URL")
	if url == "" {
		return nil
	}
	client, err := sandboxexec.New(url, os.Getenv("SANDBOX_KEY"), os.Getenv("SANDBOX_CA_FILE"))
	if err != nil {
		slog.Error("离线沙箱配置无效", "err", err)
		os.Exit(1)
	}
	if strings.HasPrefix(url, "http://") {
		slog.Warn("平台与离线沙箱之间为明文，仅适合受信网络调试")
	}
	slog.Info("离线断网沙箱工具 sandbox_exec 已启用", "url", url)
	return client
}

// piTimeout 会话与定时任务单次运行上限，两处共用
func piTimeout(params *runparam.Store) func() time.Duration {
	return func() time.Duration { return params.Seconds("PI_TIMEOUT_SECONDS") }
}

// startChat 对话与定时任务会话服务（进程内 Solaris Go 运行时），并恢复上次退出时未完成的会话。
func startChat(ctx context.Context, db *sql.DB, client *ent.Client, rules sigma.Catalog, hub *response.Hub, webhook *notify.Webhook, conf func() aiconf.Config, queryRoles *queryrole.Provisioner, suppressionReviewer *suppressreview.Reviewer, aiRT *airuntime.Runtime, params *runparam.Store) *agentchat.Service {
	// 0 关闭子巡检员委派（agentchat 里负数表示关闭）
	taskDelegationMin := func() int {
		if n := params.Int("TASK_DELEGATION_MIN_ASSETS"); n > 0 {
			return n
		}
		return -1
	}
	chat := &agentchat.Service{Base: ctx, Rules: rules, Timeout: piTimeout(params), DB: client, SQL: db, Gate: &commandgate.Gate{DB: client, Hub: hub, ApprovalTimeout: func() time.Duration { return params.Seconds("PI_APPROVAL_TIMEOUT_SECONDS") }, Notify: feishuapproval.ApprovalNotifier(client, webhook.Send)},
		AIRuntime: aiRT, SandboxExec: newSandboxExec(),
		FallbackModels:    func() string { return conf().FallbackModels },
		FallbackEndpoints: func() []modelroute.Endpoint { return conf().Routes(true) },
		AI:                func() (string, string, string) { c := conf(); return c.BaseURL, c.APIKey, c.PiModel }, Query: queryRoles,
		GroupDailyTokens: func() int { return params.Int("PI_GROUP_DAILY_TOKENS") }, MaxTurns: func() int { return params.Int("PI_MAX_TURNS") },
		TaskDelegationMinAssets: taskDelegationMin,
		// 长会话在 Solaris 进程内自动压紧上下文，保留 FoldAbove 供旧会话历史回读兜底
		FoldAbove: getenvInt("PI_HISTORY_FOLD_KB", 64) * 1024}
	// AI 发起的待批准命令由 AI 审计员当场评审（经统一 Solaris 运行时按会话模型路由），不再阻塞等人
	reviewer := &commandreview.Reviewer{
		DB:      client,
		Runtime: aiRT,
	}
	chat.Gate.Reviewer = reviewer.Review
	// 抑制草案同样当场评审，审计员把结论和理由交回给提议的会话
	chat.ReviewSuppression = suppressionReviewer.Review
	go chat.Recover(ctx)
	return chat
}

// startScheduler 预设任务：Pi 启用才调度，集群单活；报告与失败通知走与 incident 相同的 webhook
// 返回的通道在调度器完全退出后关闭：停机时要等它把被打断的运行记成 interrupted，
// 否则进程先退出，运行记录停在 running，只能等执行期限过了按失败清理，接手的 leader 也不会重跑
func startScheduler(ctx context.Context, db *sql.DB, client *ent.Client, chat *agentchat.Service, conf func() aiconf.Config, webhook *notify.Webhook, params *runparam.Store) <-chan struct{} {
	report.Chromium = getenv("CHROMIUM_PATH", "chromium")
	// 错峰窗口调度器与任务页共用，必须在 HTTP 服务起来之前设好
	schedule.Spread = func() time.Duration { return params.Minutes("SCHEDULE_SPREAD_MINUTES") }
	scheduler := &schedule.Scheduler{
		DB: client, Runner: chat,
		Dir:          getenv("TASKS_PATH", "../tasks"),
		Interval:     time.Duration(getenvInt("SCHEDULE_INTERVAL_SECONDS", 30)) * time.Second,
		DefaultModel: func() string { return conf().PiModel },
		Notify:       webhook.Send,
		Later:        webhook.Later,
		Timeout:      piTimeout(params),
		MaxRunning:   func() int { return conf().EffectiveTaskMaxRunning() },
	}
	// 常驻：任务定义照常同步到库里，Pi 模型配上才运行
	done := make(chan struct{})
	go func() {
		defer close(done)
		cluster.RunLeader(ctx, db, "schedule", scheduler.Run)
	}()
	return done
}

// loadEnroll 主机在线接入配置。
func loadEnroll(client *ent.Client, onlineWindow func() time.Duration) *enroll.Service {
	enrollSvc, err := enroll.FromEnv(client, onlineWindow)
	if err != nil {
		slog.Error("主机接入配置无效", "err", err)
		os.Exit(1)
	}
	if reason := enrollSvc.Disabled(); reason != "" {
		slog.Warn("主机在线接入未启用", "reason", reason)
	}
	return enrollSvc
}

// newImportLLM 运维文档导入：AI 解析主机清单，截图与扫描件走视觉模型（AI_VISION_MODEL，不配就用研判模型）。
// 端点、密钥、超时、输出上限与重试次数按控制台当时的配置取，关掉隐式思考
func newImportLLM(conf func() aiconf.Config, model string) *triage.LLM {
	l := triage.NewLLM("", "", "", 0)
	l.NoThinking, l.MaxTokens = true, 16384
	l.RequestTimeout = func() time.Duration { return conf().EffectiveRequestTimeout() }
	l.MaxRetries = func() int { return conf().EffectiveMaxRetries() }
	l.MaxOutputTokens = func() int { return conf().EffectiveMaxOutputTokens() }
	l.Endpoint = func() (string, string, string) {
		c := conf()
		return c.BaseURL, cmp.Or(model, c.Model, c.PiModel), c.APIKey
	}
	return l
}

// archiveConn 冷归档读取用的连接：只有 EVENT_ARCHIVE_READ=1 才接上，默认关闭。
// 开启时先确保冷归档表存在；建表失败只记日志并降级为「没有冷层」——事件页不能因为
// 冷归档起不来就整页报错，server 更不该因此起不来。阶段 B1 只读，归档写入仍然走 CLI。
func archiveConn(ctx context.Context, db *sql.DB) *sql.DB {
	if getenv("EVENT_ARCHIVE_READ", "") != "1" {
		// 关着时检索与改动前一致、不报冷层缺口；库里已经有冷块却没开读，是部署配置错了，
		// 在启动日志里如实告警，而不是让每次检索都弹提示
		if ext, err := eventarchive.ArchiveExtent(ctx, db); err == nil && ext.Has {
			slog.Warn("库里有冷归档数据，但 EVENT_ARCHIVE_READ 未开启：事件检索与调查不会覆盖已归档的历史",
				"first", ext.First, "last", ext.Last)
		}
		return nil
	}
	if err := eventarchive.EnsureSchema(ctx, db); err != nil {
		slog.Warn("冷归档读取已开启，但初始化冷归档表失败，本次按没有冷层运行", "err", err)
		return nil
	}
	return db
}

// archiveDedup 把冷归档的两个只读函数接到接入路径的最小接口（ingest.ArchiveDedup）上：
// 依赖方向仍是 main → 两个包，ingest 不 import eventarchive，eventarchive 也不知道自己在被谁调用。
type archiveDedup struct{ db *sql.DB }

// Archived 只在事件时间不晚于归档边界时被调用（罕见的重传路径）。
func (a archiveDedup) Archived(ctx context.Context, id uuid.UUID) (bool, error) {
	return eventarchive.Exists(ctx, a.db, id)
}

// ArchiveBoundary 由 ingest 侧的 CachedArchive 缓存 60 秒，不会逐条事件查库。
func (a archiveDedup) ArchiveBoundary(ctx context.Context) (time.Time, bool, error) {
	return eventarchive.Boundary(ctx, a.db)
}

// registerSQLRoutes 直接查库的接口：时序缺口、指令核验与身份观测。
func registerSQLRoutes(routes *http.ServeMux, db *sql.DB) {
	routes.Handle("/api/temporal-gaps", api.TemporalGaps(db))
	routes.Handle("/api/temporal-rule-snapshots", api.TemporalRuleSnapshots(db))
	routes.Handle("/api/temporal-rule-snapshots/", api.TemporalRuleSnapshots(db))
	verifications := api.CommandVerifications(db)
	routes.Handle("/api/commands/{id}/verifications", verifications)
	routes.Handle("/api/commands/{id}/verifications/{verificationId}", verifications)
	routes.Handle("/api/identity-observations", api.IdentityObservations(db))
	routes.Handle("/api/local-account-snapshots", api.LocalAccountSnapshots(db))
	routes.Handle("/api/local-account-snapshots/", api.LocalAccountSnapshots(db))
	routes.Handle("/api/identity-observations/", api.IdentityCandidates(db))
	identities := api.Identities(db)
	routes.Handle("/api/identities", identities)
	routes.Handle("/api/identities/", identities)
	routes.Handle("/api/identity-links/", identities)
	routes.Handle("/api/identity-rejections/", identities)
	routes.Handle("/api/assets/{id}/identity-accounts", identities)
	directoryAPI := api.IdentityDirectories(db)
	routes.Handle("/api/identity-directories", directoryAPI)
	routes.Handle("/api/identity-directories/", directoryAPI)
}

// registerHostRoutes 主机导入、初始化向导、研判准确率与软件漏洞接口，并启动漏洞库同步。
func registerHostRoutes(ctx context.Context, routes *http.ServeMux, db *sql.DB, client *ent.Client, rules sigma.Catalog, credentialVault *hostimport.Vault, enrollSvc *enroll.Service, conf func() aiconf.Config, aiRT *airuntime.Runtime) {
	routes.Handle("/api/host-import/", api.HostImports(&hostimport.Service{DB: client, Vault: credentialVault, Runtime: aiRT, VisionModel: os.Getenv("AI_VISION_MODEL"), LLM: newImportLLM(conf, ""), VisionLLM: newImportLLM(conf, os.Getenv("AI_VISION_MODEL"))}, enrollSvc, os.Getenv("ENROLL_PUBLIC_URL"), getenv("ENROLL_SSH_ENABLED", "false") == "true"))
	setup := api.Setup(client)
	routes.Handle("/api/setup", setup)
	routes.Handle("/api/setup/", setup)
	// 比 /api/settings/ 更具体，ServeMux 优先匹配；门槛同样是 admin
	routes.Handle("/api/settings/ai/accuracy", api.AIAccuracy(db, rules))
	// 软件漏洞：资产详情与攻击面；漏洞库每天从 OSV 同步（VULN_DIR 指向离线目录时不联网）
	vulnAPI := api.Vulns(client, db)
	routes.Handle("/api/assets/{id}/vulns", vulnAPI)
	routes.Handle("/api/vulns/summary", vulnAPI)
	if getenvInt("VULN_SYNC_HOURS", 24) > 0 {
		syncer := &vuln.Syncer{DB: client, SQL: db, BaseURL: getenv("VULN_OSV_URL", vuln.DefaultBaseURL), Dir: os.Getenv("VULN_DIR"),
			Interval: time.Duration(getenvInt("VULN_SYNC_HOURS", 24)) * time.Hour}
		go cluster.RunLeader(ctx, db, "vuln-sync", syncer.Run)
	}
}

// registerSettingsRoutes 诱饵部署、系统设置、情报订阅与接入令牌接口。
func registerSettingsRoutes(routes *http.ServeMux, db *sql.DB, client *ent.Client, credentialVault *hostimport.Vault, notifySettings *notify.Settings, webhook *notify.Webhook, aiConf *aiconf.Store, intelFeeds *intel.Feeds, enrollSvc *enroll.Service, dists enroll.Dists, deceptionStore *decoy.Store) {
	routes.Handle("/api/decoy-install/", api.DecoyInstalls(&hostimport.Service{DB: client, Vault: credentialVault}, api.DecoyInstallConfig{Store: deceptionStore, PublicURL: os.Getenv("ENROLL_PUBLIC_URL"), DistDir: os.Getenv("DECOY_DIST_DIR")}))
	routes.Handle("/api/settings/", api.Settings(client, notifySettings, webhook, aiConf, db))
	routes.Handle("/api/intel/feeds", api.IntelFeeds(client, intelFeeds))
	routes.Handle("/api/intel/feeds/", api.IntelFeeds(client, intelFeeds))
	enrollTokens := api.EnrollTokens(client, enrollSvc, dists)
	routes.Handle("/api/enroll-tokens", enrollTokens)
	routes.Handle("/api/enroll-tokens/", enrollTokens)
}

// registerAIRoutes 日志检索「问 AI」与资产图谱接口。conn 是冷归档读取连接（受
// EVENT_ARCHIVE_READ 闸门控制，由调用方传入）：热表查不到的日志按 id 定位冷事件，
// 与 /api/events 共用同一个受控连接。
func registerAIRoutes(ctx context.Context, routes *http.ServeMux, client *ent.Client, conn *sql.DB, llmFor func(string) *triage.LLM, assetEngine *assetmap.Engine, aiRT *airuntime.Runtime, params *runparam.Store) {
	// 日志检索里的「问 AI」：交互式调用，优先经统一 Solaris 运行时执行
	explainLLM := llmFor("explain")
	explainLLM.NoThinking, explainLLM.MaxTokens = true, triage.ShortReplyTokens
	eventAI := api.EventAI(client, conn, explainLLM, aiRT)
	for _, path := range api.EventAIPaths {
		routes.Handle(path, eventAI)
	}
	assetMap := api.AssetMap(client, func() bool { return assetEngine.AIEnabled(ctx) }, func() bool { return params.Bool("DEVICE_NAMES_ACROSS_GROUPS") })
	for _, path := range api.AssetMapPaths {
		routes.Handle(path, assetMap)
	}
	contacts := api.Contacts(client)
	for _, path := range api.ContactPaths {
		routes.Handle(path, contacts)
	}
}

// publicMux 外层路由：指标、健康检查与免登录的接入端点，其余交给需登录的 app。
func publicMux(app http.Handler, db *sql.DB, client *ent.Client, registry *prometheus.Registry, enrollSvc *enroll.Service, dists enroll.Dists, events eventbus.Bus, notify func(ctx context.Context, title, body, path string) error, deceptionStore *decoy.Store, params *runparam.Store, intelStore *intel.Store, links *api.Links) *http.ServeMux {
	mux := http.NewServeMux()
	// 集成 API 的闸门是控制台里由全局管理员启用的集成与签发的 Token，不再另设全局开关；
	// 游标密钥由 HOST_CREDENTIAL_KEY 派生，没配主密钥时集成 API 返回 503
	var cursorKey []byte
	if key := os.Getenv("HOST_CREDENTIAL_KEY"); key != "" {
		var err error
		if cursorKey, err = hostimport.DeriveKey(key, "openxdr/integration-cursor/v1"); err != nil {
			slog.Error("凭据加密配置无效")
			os.Exit(1)
		}
	}
	integrationAPI := &integration.Service{DB: client, CursorKey: cursorKey, Notify: notify, Intel: intelStore,
		Flows: func(ctx context.Context, origin flowinput.Origin, event flowinput.Event) error {
			return events.Publish(ctx, ingest.FlowEnvelope(origin, event))
		},
		Suricata: func(ctx context.Context, origin suricata.Origin, event suricata.Event) error {
			return events.Publish(ctx, ingest.SuricataEnvelope(origin, event))
		},
		Events: func(ctx context.Context, origin connector.Origin, batch []connector.Event) error {
			return integration.PublishConnectorEvents(ctx, events, ingest.ConnectorEnvelope, origin, batch)
		},
		ConnectorEnabled: func() bool {
			return params != nil && params.Bool("CONNECTOR_INGEST_ENABLED")
		},
		ConnectorRateLimit: func() int {
			if params == nil {
				return integration.DefaultConnectorEventsPerMinute
			}
			return params.Int("CONNECTOR_EVENTS_PER_MINUTE")
		},
		ConnectorBacklog: func() (uint64, bool) {
			return eventbus.ConnectorPending(events)
		},
		AV: func(ctx context.Context, origin av.Origin, event av.Event) error {
			return events.Publish(ctx, ingest.AVEnvelope(origin, event))
		}}
	if links != nil {
		links.MapPublic(mux, integrationAPI)
	}
	mux.Handle("/api/integration/v1/", integrationAPI.Handler())
	mux.Handle("/metrics", telemetry.Handler(registry))
	// 接入端点免登录：安装脚本与二进制公开，注册靠令牌
	mux.Handle("/api/enroll/", enrollSvc.Public(dists))
	mux.Handle("/api/decoy-runtime/", api.GateDeception(deceptionStore, http.StatusForbidden, api.DecoyRuntime(client)))
	mux.Handle("/api/deception-runtime/", api.GateDeception(deceptionStore, http.StatusForbidden, api.DeceptionRuntime(client)))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		if err := db.PingContext(r.Context()); err != nil || !events.Ready() {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ready\n"))
	})
	mux.Handle("/", app)
	return mux
}

// serveUntilDone 服务 HTTP 直到出错或收到退出信号，然后依次排空 HTTP、Pi 会话与 gRPC。
func serveUntilDone(ctx context.Context, httpServer *http.Server, chat *agentchat.Service, scheduler <-chan struct{}, grpcServer *grpc.Server) {
	httpErr := make(chan error, 1)
	go func() { httpErr <- httpServer.ListenAndServe() }()
	select {
	case err := <-httpErr:
		if !errors.Is(err, http.ErrServerClosed) {
			slog.Error("HTTP 退出", "err", err)
			os.Exit(1)
		}
	case <-ctx.Done():
		slog.Info("收到退出信号，开始排空连接")
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutdownCtx)
	chat.Wait(shutdownCtx)
	select {
	case <-scheduler:
	case <-shutdownCtx.Done():
		slog.Warn("等待定时任务收尾超时")
	}
	grpcDone := make(chan struct{})
	go func() { grpcServer.GracefulStop(); close(grpcDone) }()
	select {
	case <-grpcDone:
	case <-shutdownCtx.Done():
		grpcServer.Stop()
	}
}

func configureLogging() {
	level := slog.LevelInfo
	switch strings.ToLower(os.Getenv("LOG_LEVEL")) {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}
	opts := &slog.HandlerOptions{Level: level}
	if os.Getenv("LOG_FORMAT") == "json" {
		slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, opts)))
		return
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, opts)))
}

// isolationAllowlist 隔离主机时必须放行的地址。默认放行 server 的 gRPC 端点，
// 否则 agent 隔离后收不到解除指令，只能人工上机处理。
func isolationAllowlist() []string {
	if v := os.Getenv("ISOLATION_ALLOW"); v != "" {
		var out []string
		for _, item := range strings.Split(v, ",") {
			if item = strings.TrimSpace(item); item != "" {
				out = append(out, item)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	slog.Warn("未配置 ISOLATION_ALLOW，主机隔离将被 agent 拒绝执行")
	return nil
}

// unprotected 放行清单里认不出数字 IP 的条目（域名、网段）：WAF 封锁按 IP 比对，护不住它们
func unprotected(allowlist []string) []string {
	return slices.DeleteFunc(slices.Clone(allowlist), func(s string) bool { return len(response.ProtectedAddrs([]string{s})) > 0 })
}

// hostSet 逗号分隔的主机名清单转集合。
func hostSet(v string) map[string]bool {
	set := map[string]bool{}
	for _, h := range strings.Split(v, ",") {
		if h = strings.TrimSpace(h); h != "" {
			set[h] = true
		}
	}
	return set
}

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func getenvInt(key string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(key)); err == nil {
		return v
	}
	return def
}

func envDuration(key string, def time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		slog.Warn("环境变量时长无效，使用默认值", "key", key, "value", raw, "default", def)
		return def
	}
	return d
}

// startIntegrationDelivery 有 HOST_CREDENTIAL_KEY 才能解开签名密钥、投递出站消息；
// 订阅本身要全局管理员显式创建，不再另设全局开关。没有主密钥时只维护本地队列与保留期。
func startIntegrationDelivery(ctx context.Context, client *ent.Client, vault *hostimport.Vault, allow *integration.OutboundAllow) {
	worker := &integration.Worker{DB: client, Vault: vault, Allow: allow}
	if vault == nil {
		go worker.RunMaintenance(ctx)
		return
	}
	if allow.Locked != "" {
		if _, err := integration.CleanAllow(strings.Split(allow.Locked, ",")); err != nil {
			slog.Error("INTEGRATION_WEBHOOK_ALLOW 无效", "err", err)
			os.Exit(1)
		}
	}
	go worker.Run(ctx)
}

// commandSigner 指令签名私钥：启用响应必须配置；未启用时配了也加载，让 agent 提前固定公钥。
// 不退回临时密钥——agent 固定的是第一把见到的公钥，换钥匙等于全网指令失效
func commandSigner(enabled bool) ed25519.PrivateKey {
	path := os.Getenv("COMMAND_SIGNING_KEY_FILE")
	if path == "" {
		if enabled {
			slog.Error("RESPONSE_ENABLED=true 必须配置 COMMAND_SIGNING_KEY_FILE（gencerts 生成的 command-signing.key）")
			os.Exit(1)
		}
		return nil
	}
	key, err := response.LoadSigner(path)
	if err != nil {
		slog.Error("指令签名私钥加载失败", "err", err)
		os.Exit(1)
	}
	return key
}

func productLinks(trafficLookup *api.Traffic, containmentEngine *containment.Engine, hub *response.Hub, notifySettings *notify.Settings, params *runparam.Store) *api.Links {
	links := &api.Links{Traffic: trafficLookup, Engine: containmentEngine, PublicKey: hub.SignerPublic(),
		ConnectorEnabled: func() bool { return params.Bool("CONNECTOR_INGEST_ENABLED") },
		Origin: func(ctx context.Context) string {
			target, err := notifySettings.Current(ctx)
			if err != nil {
				return ""
			}
			return api.PlatformOrigin(target.LinkBase)
		}}
	if containmentEngine != nil {
		containmentEngine.PlatformOrigin = links.Origin
	}
	return links
}
