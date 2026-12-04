package maintenance

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"openxdr/server/ent"
)

func TestPatroniDiscovery(t *testing.T) {
	const self = `{"patroni":{"name":"db-a"},"role":"replica"}`
	const vip = `{"patroni":{"name":"db-b"},"role":"primary"}`
	const other = `{"patroni":{"name":"db-c"},"role":"replica"}`
	for _, tc := range []struct {
		name               string
		replies            []string
		wantIndex          int
		wantName, wantRole string
	}{
		{"hostname_beats_virtual_address", []string{vip, self}, 1, "db-a", "replica"},
		{"agreeing_aliases_identify_one_member", []string{vip, vip}, 0, "db-b", "primary"},
		{"conflicting_aliases_refused", []string{vip, other}, -1, "", ""},
		{"skips_malformed_status", []string{"{", self}, 1, "db-a", "replica"},
		{"unnamed_member_is_unusable", []string{`{"role":"primary"}`}, -1, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var addresses []string
			for _, reply := range tc.replies {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path != "/patroni" || r.Method != http.MethodGet {
						t.Errorf("意外状态请求 %s %s", r.Method, r.URL.Path)
					}
					io.WriteString(w, reply)
				}))
				t.Cleanup(srv.Close)
				addresses = append(addresses, srv.URL)
			}
			p := Patroni{Addrs: func(*ent.Asset) []string { return addresses }}
			got, err := p.member(t.Context(), &ent.Asset{Hostname: "db-a"})
			if tc.wantIndex < 0 {
				if err == nil || got != nil {
					t.Fatalf("应拒绝无法确认的成员，得到 %+v，错误 %v", got, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.addr != addresses[tc.wantIndex] || got.name != tc.wantName || got.role != tc.wantRole {
				t.Fatalf("成员识别有误: %+v", got)
			}
		})
	}
	t.Run("filters_asset_addresses_before_probe", func(t *testing.T) {
		p := Patroni{Port: 8008}
		a := ent.Asset{IPAddrs: []string{"172.16.0.1", "10.0.0.4", "172.31.255.255", "192.168.2.1", "2001:db8::1", "203.0.113.1", "invalid"}}
		got := p.addrs(&a)
		if !slices.Equal(got, []string{"http://10.0.0.4:8008", "http://192.168.2.1:8008"}) {
			t.Fatalf("候选地址 %v", got)
		}
	})
}

func TestPatroniReplicaHealth(t *testing.T) {
	for _, tc := range []struct {
		name string
		code int
		want bool
	}{
		{"ready_replica", 200, true},
		{"lagging_replica", 503, false},
		{"redirect_is_not_readiness", 307, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/elsewhere" {
					t.Error("健康检查跟随了重定向")
					return
				}
				if r.URL.Path != "/replica" {
					t.Errorf("健康检查路径 %s", r.URL.Path)
				}
				w.Header().Set("Location", "/elsewhere")
				w.WriteHeader(tc.code)
			}))
			defer srv.Close()
			if got := (&Patroni{}).healthyReplica(t.Context(), &member{addr: srv.URL}); got != tc.want {
				t.Fatalf("副本健康状态 %t，期望 %t", got, tc.want)
			}
		})
	}
	t.Run("canceled_probe_is_unhealthy", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("取消后仍发出探测") }))
		defer srv.Close()
		if (&Patroni{}).healthyReplica(ctx, &member{addr: srv.URL}) {
			t.Fatal("已取消的探测将副本判为健康")
		}
	})
}
