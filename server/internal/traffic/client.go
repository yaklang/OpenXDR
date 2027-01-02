package traffic

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"openxdr/server/ent"
	"openxdr/server/ent/trafficsource"
	"openxdr/server/internal/hostimport"
	"openxdr/server/internal/integration"
)

type Query struct {
	Version int `json:"version"`
	Window
	Filters
	// Via 只用于 activity：认哪些代理地址写的转发头
	Via   []string `json:"via,omitempty"`
	Limit int      `json:"limit,omitempty"`
}

// valid activity 只数请求，别的条件对它都不起作用，流量源见到会拒绝
func (q Query) valid() bool {
	if !address(q.Address).IsValid() || q.From.After(q.To) || q.To.Sub(q.From) > time.Hour {
		return false
	}
	if q.View == "activity" {
		return q.Filters == Filters{View: "activity"} && q.Limit == 0 && len(q.Via) <= maxVia &&
			!slices.ContainsFunc(q.Via, func(s string) bool { return !address(s).IsValid() })
	}
	return q.Filters.Valid() && q.Via == nil && q.Limit >= 1 && q.Limit <= 50
}

const maxVia = 8

type Client struct {
	DB     *ent.Client
	Vault  *hostimport.Vault
	Allow  *integration.OutboundAllow
	mu     sync.Mutex
	states map[version]state
}

// version 配置一改就是新的一版，不受旧配置的失败与在途请求牵连。
type version struct {
	id      uuid.UUID
	updated int64
	// optional 只作参考的查询（activity）另算额度与熔断：它慢了、坏了，不能耽误核对访客地址和封锁效果
	optional bool
}

// limits 同时最多几个，连着失败几次就停五分钟，一次最多等多久
func (v version) limits() (active, failures int, timeout time.Duration) {
	if v.optional {
		return 1, 2, 4 * time.Second
	}
	return 2, 5, 10 * time.Second
}

type state struct {
	active, failures int
	until            time.Time
}

func (c *Client) enter(id version, now time.Time) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.states == nil {
		c.states = make(map[version]state)
	}
	s := c.states[id]
	if now.Before(s.until) {
		return "circuit_open"
	}
	if active, _, _ := id.limits(); s.active >= active {
		return "busy"
	}
	s.active++
	c.states[id] = s
	return ""
}

func (c *Client) leave(id version, reason string, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.states[id]
	s.active--
	switch reason {
	case "invalid_argument", "canceled":
	case "":
		s.failures = 0
	default:
		s.failures++
		if _, failures, _ := id.limits(); s.failures >= failures {
			s.until = now.Add(5 * time.Minute)
			s.failures = 0
		}
	}
	if s.active == 0 && s.failures == 0 && !now.Before(s.until) {
		delete(c.states, id)
		return
	}
	c.states[id] = s
}

func Binding(id uuid.UUID) string { return "traffic-source:" + id.String() }

func Roots(ca string) (*x509.CertPool, error) {
	if ca == "" {
		return nil, nil
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		return nil, err
	}
	for rest := []byte(ca); len(rest) > 0; {
		block, tail := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, errors.New("无效的 CA 证书")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		pool.AddCert(cert)
		rest = bytes.TrimSpace(tail)
	}
	return pool, nil
}

// ActivityStatus 把已发往流量源的 activity 查询结果归类为展示状态：ok（可用）、unsupported（不支持）、error（最近失败）。
func ActivityStatus(reason string) (status, errCode string) {
	switch reason {
	case "":
		return "ok", ""
	case "invalid_argument":
		return "unsupported", ""
	default:
		return "error", reason
	}
}

// Lookup 测试和人工查询共用并发额度、熔断与状态记录。
func (c *Client) Lookup(ctx context.Context, src *ent.TrafficSource, q Query) (Answer, string) {
	if !q.valid() {
		return Answer{}, "invalid_argument"
	}
	key := version{src.ID, src.UpdatedAt.UnixNano(), q.View == "activity"}
	if reason := c.enter(key, time.Now()); reason != "" {
		return Answer{}, reason
	}
	q.Version = 1
	_, _, timeout := key.limits()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	answer, reason := c.fetch(ctx, src, q)
	now := time.Now()
	c.leave(key, reason, now)
	if c.DB != nil && reason != "canceled" {
		if !key.optional && reason != "invalid_argument" {
			// 旧配置在途请求不覆盖新配置的状态，状态写入本身不改变配置版本。
			upd := c.DB.TrafficSource.Update().Where(trafficsource.IDEQ(src.ID), trafficsource.UpdatedAtEQ(src.UpdatedAt)).SetUpdatedAt(src.UpdatedAt)
			if reason == "" {
				upd.SetLastSuccessAt(now)
			} else {
				upd.SetLastErrorAt(now).SetLastError(reason)
			}
			saveCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
			defer stop()
			if err := upd.Exec(saveCtx); err != nil {
				slog.Warn("流量源状态未能保存", "source", src.ID, "err", err)
			} else if reason == "" {
				integration.RecordActivity(saveCtx, c.DB, src.ID, "lookup", 1)
			}
		} else if key.optional {
			status, errCode := ActivityStatus(reason)
			upd := c.DB.TrafficSource.Update().Where(trafficsource.IDEQ(src.ID), trafficsource.UpdatedAtEQ(src.UpdatedAt)).SetUpdatedAt(src.UpdatedAt).
				SetActivityStatus(status).SetActivityCheckedAt(now).SetActivityError(errCode)
			saveCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
			defer stop()
			if err := upd.Exec(saveCtx); err != nil {
				slog.Warn("流量源请求总量状态未能保存", "source", src.ID, "err", err)
			}
		}
	}
	return answer, reason
}

func (c *Client) fetch(ctx context.Context, src *ent.TrafficSource, q Query) (Answer, string) {
	policy, err := c.Allow.Policy(ctx)
	if err != nil {
		return Answer{}, requestFailure(ctx, err)
	}
	secret, err := c.Vault.Open(src.Secret, Binding(src.ID))
	if err != nil || secret.Password == "" {
		return Answer{}, "source_error"
	}
	return q.send(ctx, policy.Transport(), src.URL, src.Ca, secret.Password)
}

// 查询者自己断开（关抽屉、换条件）不是流量源的故障，不记状态也不计入熔断。
func requestFailure(ctx context.Context, err error) string {
	if errors.Is(ctx.Err(), context.Canceled) {
		return "canceled"
	}
	var timeout net.Error
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout() {
		return "timeout"
	}
	return "source_error"
}

func (q Query) send(ctx context.Context, tr *http.Transport, base, ca, token string) (Answer, string) {
	u, err := integration.ValidateTarget(base)
	if err != nil || u.ForceQuery {
		return Answer{}, "source_error"
	}
	roots, err := Roots(ca)
	if err != nil {
		return Answer{}, "source_error"
	}
	tr.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	defer tr.CloseIdleConnections()
	client := http.Client{Transport: tr, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	data, err := json.Marshal(q)
	if err != nil {
		return Answer{}, "invalid_argument"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(base, "/")+"/v1/query", bytes.NewReader(data))
	if err != nil {
		return Answer{}, "source_error"
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return Answer{}, requestFailure(ctx, err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case 400:
		return Answer{}, "invalid_argument"
	case 429:
		return Answer{}, "busy"
	case 504:
		return Answer{}, "timeout"
	case 200:
	default:
		return Answer{}, "source_error"
	}
	const maxBytes = 1 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return Answer{}, requestFailure(ctx, err)
	}
	if len(body) > maxBytes {
		return Answer{}, "invalid_answer"
	}
	return q.decode(body, token)
}
