// Package integration 为外部系统提供独立身份与有界 API，不使用浏览器用户上下文。
package integration

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"openxdr/server/ent"
	"openxdr/server/ent/group"
	"openxdr/server/ent/integrationgroup"
	"openxdr/server/ent/integrationtoken"
	"openxdr/server/internal/audit"
	"openxdr/server/internal/av"
	"openxdr/server/internal/connector"
	"openxdr/server/internal/flowinput"
	"openxdr/server/internal/intel"
	"openxdr/server/internal/suricata"
)

// RateLimitedRequests 进程内累计拒绝数；重启清零，按 read/write 区分。
var RateLimitedRequests = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "openxdr_integration_rate_limited_total", Help: "集成 API 被限流的请求数"}, []string{"kind"})

var ReadScopes = []string{"assets:read", "incidents:read"}
var AllowedScopes = []string{"assets:read", "incidents:read", "tickets:write", "incidents:resolve", "suricata:write", "flows:write", "av:write", "intents:write", "events:write", "intel:read", ScopeActions}

// ScopeActions 外部执行器来取封锁任务、回报结果
const ScopeActions = "actions:execute"

// ActionsConflict 执行任务的身份不能同时写数据：上报告警的一方不能执行处置，执行处置的一方不能给自己造证据，
// 也不能改事件结论：按误报结案会解除封锁
func ActionsConflict(scopes []string) bool {
	return slices.Contains(scopes, ScopeActions) && slices.ContainsFunc(scopes, func(s string) bool { return strings.HasSuffix(s, ":write") || s == "incidents:resolve" })
}

func ValidScopes(scopes []string) bool {
	if len(scopes) == 0 || len(scopes) > len(AllowedScopes) {
		return false
	}
	seen := map[string]bool{}
	for _, v := range scopes {
		if !slices.Contains(AllowedScopes, v) || seen[v] {
			return false
		}
		seen[v] = true
	}
	return true
}
func TokenHash(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

type principal struct {
	Integration *ent.Integration
	Token       *ent.IntegrationToken
	Groups      []uuid.UUID
}
type principalKey struct{}
type bucket struct {
	tokens float64
	at     time.Time
}
type Service struct {
	PlatformOrigin func(context.Context) string
	Flows          func(context.Context, flowinput.Origin, flowinput.Event) error
	DB             *ent.Client
	CursorKey      []byte
	// Suricata 把通过认证的 EVE 告警写入持久事件队列；为空时该接口不可用
	Suricata func(context.Context, suricata.Origin, suricata.Event) error
	// Events 批量发布通过校验的通用连接器事件；为空时该接口不可用
	Events func(context.Context, connector.Origin, []connector.Event) error
	// ParseEvents 解析 NDJSON 连接器事件批；为空时默认使用 connector.ParseBatch
	ParseEvents func(body []byte, received time.Time) ([]connector.Event, []connector.LineError, error)
	// ConnectorEnabled 返回 CONNECTOR_INGEST_ENABLED 当前生效值；为空时按关闭处理
	ConnectorEnabled func() bool
	// ConnectorRateLimit 返回 CONNECTOR_EVENTS_PER_MINUTE 当前生效值；为空时按默认 30000 处理
	ConnectorRateLimit func() int
	// ConnectorBacklog 返回连接器通道待处理消息数；为空或返回 false 表示无队列（如单机直连）
	ConnectorBacklog func() (uint64, bool)
	// ConnectorBacklogLimit 连接器通道积压超过该值时 429 拒收连接器事件；为 0 时取 DefaultConnectorBacklogLimit
	ConnectorBacklogLimit uint64
	// AV 把通过认证的扫描结论写入持久事件队列；为空时该接口不可用
	AV func(context.Context, av.Origin, av.Event) error
	// Actions 外部执行器取任务与回执；为空表示没开 RESPONSE_ENABLED，接口回 503
	Actions ActionBroker
	// Notify 运维意图登记的实时推送；为空时不推
	Notify func(ctx context.Context, title, body, path string) error
	// Intel 外部工单回写事件状态时确认/撤销 IOC；为空时只改状态
	Intel        *intel.Store
	mu           sync.Mutex
	buckets      map[uuid.UUID]bucket
	writeBuckets map[uuid.UUID]bucket
	eventBuckets map[uuid.UUID]bucket
	now          func() time.Time
}

func (s *Service) allow(id uuid.UUID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if s.buckets == nil {
		s.buckets = map[uuid.UUID]bucket{}
	}
	b, ok := s.buckets[id]
	if !ok {
		b = bucket{20, now}
	}
	b.tokens = min(20, b.tokens+now.Sub(b.at).Seconds())
	b.at = now
	allowed := b.tokens >= 1
	if allowed {
		b.tokens--
	}
	s.buckets[id] = b
	if len(s.buckets) > 1000 {
		for k, v := range s.buckets {
			if now.Sub(v.at) > time.Minute {
				delete(s.buckets, k)
			}
		}
	}
	return allowed
}
func (s *Service) allowWrite(id uuid.UUID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.writeBuckets == nil {
		s.writeBuckets = map[uuid.UUID]bucket{}
	}
	now := time.Now()
	b, ok := s.writeBuckets[id]
	if !ok {
		b = bucket{10, now}
	}
	b.tokens = min(10, b.tokens+now.Sub(b.at).Seconds()/6)
	b.at = now
	allowed := b.tokens >= 1
	if allowed {
		b.tokens--
	}
	s.writeBuckets[id] = b
	if len(s.writeBuckets) > 1000 {
		for k, v := range s.writeBuckets {
			if now.Sub(v.at) > time.Minute {
				delete(s.writeBuckets, k)
			}
		}
	}
	return allowed
}
func JSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func Error(w http.ResponseWriter, status int, code, message string) {
	JSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": message, "requestId": w.Header().Get("X-Request-ID")}})
}
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/integration/v1/assets", s.assets)
	mux.HandleFunc("GET /api/integration/v1/assets/{id}", s.assets)
	mux.HandleFunc("GET /api/integration/v1/incidents", s.incidents)
	mux.HandleFunc("GET /api/integration/v1/incidents/{id}", s.incidents)
	mux.HandleFunc("PUT /api/integration/v1/incidents/{id}/tickets/{externalId}", s.putTicket)
	mux.HandleFunc("POST /api/integration/v1/incidents/{id}/resolution", s.resolve)
	mux.HandleFunc("POST /api/integration/v1/suricata/events", s.suricataEvents)
	mux.HandleFunc("POST /api/integration/v1/av/events", s.avEvents)
	mux.HandleFunc("GET /api/integration/v1/av/rules", s.avRules)
	mux.HandleFunc("POST /api/integration/v1/flows/{source}/events", s.flowEvents)
	mux.HandleFunc("POST /api/integration/v1/intents", s.intents)
	mux.HandleFunc("POST /api/integration/v1/events/dispositions", s.dispositions)
	mux.HandleFunc("POST /api/integration/v1/events", s.postEvents)
	mux.HandleFunc("GET /api/integration/v1/events/{id}", s.getEvent)
	mux.HandleFunc("POST /api/integration/v1/actions/claim", s.claimActions)
	mux.HandleFunc("POST /api/integration/v1/actions/{id}/receipt", s.actionReceipt)
	mux.HandleFunc("GET /api/integration/v1/intel", s.exportIntel)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { Error(w, 404, "not_found", "no such endpoint") })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-ID", uuid.NewString())
		// 游标密钥由 HOST_CREDENTIAL_KEY 派生；没配主密钥时整个集成 API 不可用，不退回弱密钥
		if len(s.CursorKey) < 32 {
			Error(w, 503, "unavailable", "the integration API is unavailable because HOST_CREDENTIAL_KEY is not set")
			return
		}
		header := r.Header.Get("Authorization")
		if !strings.HasPrefix(header, "Bearer oxi_") || len(header) > 256 {
			Error(w, 401, "unauthorized", "invalid credentials")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		token, err := s.DB.IntegrationToken.Query().Where(integrationtoken.TokenHashEQ(TokenHash(strings.TrimPrefix(header, "Bearer "))), integrationtoken.RevokedEQ(false), integrationtoken.ExpiresAtGT(time.Now())).Only(ctx)
		if ent.IsNotFound(err) {
			Error(w, 401, "unauthorized", "invalid credentials")
			return
		}
		if err != nil {
			Error(w, 503, "unavailable", "authentication is temporarily unavailable")
			return
		}
		i, err := s.DB.Integration.Get(ctx, token.IntegrationID)
		if ent.IsNotFound(err) || err == nil && !i.Enabled {
			Error(w, 401, "unauthorized", "the integration is disabled")
			return
		}
		if err != nil {
			Error(w, 503, "unavailable", "authentication is temporarily unavailable")
			return
		}
		if _, err = s.DB.User.Get(ctx, i.OwnerID); err != nil {
			Error(w, 401, "unauthorized", "the integration owner is not active")
			return
		}
		needed := ""
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/integration/v1/assets") {
			needed = "assets:read"
		}
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/integration/v1/incidents") {
			needed = "incidents:read"
		}
		if r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/api/integration/v1/incidents/") && strings.Contains(r.URL.Path, "/tickets/") {
			needed = "tickets:write"
		}
		if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/integration/v1/incidents/") && strings.HasSuffix(r.URL.Path, "/resolution") {
			needed = "incidents:resolve"
		}
		if r.Method == http.MethodPost && r.URL.Path == "/api/integration/v1/suricata/events" {
			needed = "suricata:write"
		}
		if r.Method == http.MethodPost && r.URL.Path == "/api/integration/v1/av/events" {
			needed = "av:write"
		}
		if r.Method == http.MethodGet && r.URL.Path == "/api/integration/v1/av/rules" {
			needed = "av:write"
		}
		if r.Method == http.MethodPost && (r.URL.Path == "/api/integration/v1/flows/ntopng/events" || r.URL.Path == "/api/integration/v1/flows/nprobe/events") {
			needed = "flows:write"
		}
		if r.Method == http.MethodPost && r.URL.Path == "/api/integration/v1/intents" {
			needed = "intents:write"
		}
		if r.Method == http.MethodPost && (r.URL.Path == "/api/integration/v1/events" || r.URL.Path == "/api/integration/v1/events/dispositions") {
			needed = "events:write"
		}
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/integration/v1/events/") {
			if rest := strings.TrimPrefix(r.URL.Path, "/api/integration/v1/events/"); rest != "" && !strings.Contains(rest, "/") {
				needed = "events:write"
			}
		}
		if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/integration/v1/actions/") {
			needed = ScopeActions
		}
		if r.Method == http.MethodGet && r.URL.Path == "/api/integration/v1/intel" {
			needed = "intel:read"
		}
		if needed == "" {
			Error(w, 404, "not_found", "no such endpoint")
			return
		}
		if !slices.Contains(i.Scopes, needed) || !slices.Contains(token.Scopes, needed) {
			Error(w, 403, "forbidden", "the token lacks the scope for this endpoint")
			return
		}
		// 告警、流量、通用事件与 AV 写入是持续数据流：suricata/flows 由队列背压约束，POST /events 单独按行数和字节数限流与背压，不走面向人工调用的请求数限流
		ingest := needed == "suricata:write" || needed == "flows:write" || (needed == "events:write" && r.Method == http.MethodPost && r.URL.Path == "/api/integration/v1/events") || needed == "av:write"
		if !ingest && !s.allow(i.ID) {
			RateLimitedRequests.WithLabelValues("all").Inc()
			w.Header().Set("Retry-After", "1")
			Error(w, 429, "rate_limited", "too many requests")
			return
		}
		// 执行器一直在长轮询，一批任务会连着回最多 10 条回执，只受总请求数限流
		if !ingest && needed != ScopeActions && r.Method != http.MethodGet && !s.allowWrite(i.ID) {
			RateLimitedRequests.WithLabelValues("write").Inc()
			w.Header().Set("Retry-After", "6")
			Error(w, 429, "rate_limited", "too many write requests")
			return
		}
		grants, err := s.DB.IntegrationGroup.Query().Where(integrationgroup.IntegrationIDEQ(i.ID)).All(ctx)
		if err != nil {
			Error(w, 503, "unavailable", "could not read permissions")
			return
		}
		ids := make([]uuid.UUID, 0, len(grants))
		for _, g := range grants {
			ids = append(ids, g.GroupID)
		}
		ids, err = s.DB.Group.Query().Where(group.IDIn(ids...)).IDs(ctx)
		if err != nil {
			Error(w, 503, "unavailable", "could not read permissions")
			return
		}
		if token.LastUsedAt == nil || time.Since(*token.LastUsedAt) > time.Minute {
			_, err = s.DB.IntegrationToken.Update().Where(integrationtoken.IDEQ(token.ID), integrationtoken.Or(integrationtoken.LastUsedAtIsNil(), integrationtoken.LastUsedAtLT(time.Now().Add(-time.Minute)))).SetLastUsedAt(time.Now()).SetLastRemoteAddr(audit.RemoteAddr(r)).Save(ctx)
			if err != nil {
				Error(w, 503, "unavailable", "could not record token use")
				return
			}
		}
		ctx = context.WithValue(ctx, principalKey{}, principal{i, token, ids})
		mux.ServeHTTP(w, r.WithContext(ctx))
	})
}

// suricataEvents 接收一条 EVE 告警。来源组只能来自集成授权，且须恰好一个组，报文内的身份字段一律不采信。
func (s *Service) suricataEvents(w http.ResponseWriter, r *http.Request) {
	p := r.Context().Value(principalKey{}).(principal)
	if len(p.Groups) != 1 {
		Error(w, 403, "forbidden", "writing Suricata alerts requires exactly one authorized group")
		return
	}
	if s.Suricata == nil {
		Error(w, 503, "unavailable", "alert ingest is temporarily unavailable")
		return
	}
	origin := suricata.Origin{Observer: p.Integration.ID.String(), GroupID: p.Groups[0]}
	suricata.Accept(w, r, origin, s.Suricata, func(status int, message string) {
		code := map[int]string{400: "invalid_argument", 413: "payload_too_large"}[status]
		Error(w, status, cmp.Or(code, "unavailable"), message)
	})
}

// avEvents 接收一条扫描结论。来源组只能来自集成授权，且须恰好一个组，报文内的身份字段一律不采信。
func (s *Service) avEvents(w http.ResponseWriter, r *http.Request) {
	p := r.Context().Value(principalKey{}).(principal)
	if len(p.Groups) != 1 {
		Error(w, 403, "forbidden", "AV 写入须恰好授权一个组")
		return
	}
	if s.AV == nil {
		Error(w, 503, "unavailable", "扫描结论接入暂不可用")
		return
	}
	origin := av.Origin{IntegrationID: p.Integration.ID, Observer: p.Integration.ID.String(), GroupID: p.Groups[0]}
	av.Accept(w, r, origin, s.AV, func(status int, message string) {
		code := map[int]string{400: "invalid_argument", 413: "payload_too_large"}[status]
		Error(w, status, cmp.Or(code, "unavailable"), message)
	})
}
