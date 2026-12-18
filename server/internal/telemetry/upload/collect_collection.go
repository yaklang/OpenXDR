package upload

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"openxdr/server/internal/telemetry/payload"
)

// collectCollection 采集健康层（昨日）。
func (c *collector) collectCollection(ctx context.Context) (*payload.CollectionTier, error) {
	out := &payload.CollectionTier{}
	var err error
	if out.Capabilities, err = c.collectionCapabilities(ctx); err != nil {
		return nil, err
	}
	if out.Sensors, err = c.collectionSensors(ctx); err != nil {
		return nil, err
	}
	if out.Liveness, err = c.collectionLiveness(ctx); err != nil {
		return nil, err
	}
	out.Ingest = c.collectionIngest()
	return out, nil
}

var capabilityWhitelist = map[string]bool{
	"process": true, "files": true, "network": true, "dns": true, "auth": true,
	"inventory": true, "local-accounts": true, "persist": true, "kmod": true,
	"powershell": true, "software": true, "ssh-keys": true,
}

var pathKindWhitelist = map[string]bool{
	"ebpf": true, "netlink": true, "poll": true, "etw": true, "fanotify": true,
	"inotify": true, "rdcw": true, "afpacket": true, "afxdp": true, "other": true,
}

func normalizeCapabilityState(s string) string {
	switch s {
	case "active", "degraded", "unavailable", "disabled":
		return s
	default:
		return "unknown"
	}
}

func normalizePathKind(p string) string {
	p = strings.ToLower(strings.TrimSpace(p))
	if i := strings.IndexAny(p, ": "); i >= 0 {
		p = p[:i]
	}
	if pathKindWhitelist[p] {
		return p
	}
	return "other"
}

func capabilityReasonKind(reason string) string {
	if reason == "" {
		return ""
	}
	if strings.Contains(reason, "活性") || strings.Contains(reason, "静默") ||
		strings.Contains(reason, "收不到") || strings.Contains(reason, "持续") {
		return "silence"
	}
	if strings.Contains(reason, "自检") {
		return "self_check"
	}
	return "other"
}

type capHealth struct {
	Path       string `json:"path"`
	State      string `json:"state"`
	Reason     string `json:"reason"`
	Rebuilds   int    `json:"rebuilds"`
	Recoveries int    `json:"recoveries"`
}

// collectionCapabilities 汇总昨日在线资产 collector_health->capabilities。
func (c *collector) collectionCapabilities(ctx context.Context) ([]payload.CapabilityRow, error) {
	type key struct {
		capability, state, pathKind, reasonKind string
		silent, hasReason                       bool
	}
	type agg struct{ rebuilds, recoveries, hosts int64 }
	byKey := map[key]*agg{}
	if err := c.rows(ctx, `SELECT coalesce(collector_health->>'receivedAt',''), coalesce(collector_health->'capabilities','{}'::jsonb)::text
FROM assets
WHERE retired_at IS NULL AND parked_at IS NULL AND collector_health IS NOT NULL
  AND jsonb_typeof(collector_health->'capabilities') = 'object'`, nil, func(rows *sql.Rows) error {
		var receivedAt, capsRaw string
		if err := rows.Scan(&receivedAt, &capsRaw); err != nil {
			return err
		}
		// 仅取昨日活跃（快照更新于昨日或当前在线）
		var caps map[string]capHealth
		if json.Unmarshal([]byte(capsRaw), &caps) != nil {
			return nil
		}
		for name, ch := range caps {
			if !capabilityWhitelist[name] {
				continue
			}
			rk := capabilityReasonKind(strings.TrimSpace(ch.Reason))
			k := key{
				capability: name, state: normalizeCapabilityState(ch.State), pathKind: normalizePathKind(ch.Path),
				reasonKind: rk, silent: rk == "silence", hasReason: strings.TrimSpace(ch.Reason) != "",
			}
			a := byKey[k]
			if a == nil {
				a = &agg{}
				byKey[k] = a
			}
			a.rebuilds += int64(ch.Rebuilds)
			a.recoveries += int64(ch.Recoveries)
			a.hosts++
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("采集能力聚合失败: %w", err)
	}
	_ = time.Now
	keys := make([]key, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.capability != b.capability {
			return a.capability < b.capability
		}
		if a.state != b.state {
			return a.state < b.state
		}
		if a.pathKind != b.pathKind {
			return a.pathKind < b.pathKind
		}
		if a.silent != b.silent {
			return !a.silent && b.silent
		}
		if a.hasReason != b.hasReason {
			return !a.hasReason && b.hasReason
		}
		return a.reasonKind < b.reasonKind
	})
	out := make([]payload.CapabilityRow, 0, len(keys))
	for _, k := range keys {
		a := byKey[k]
		out = append(out, payload.CapabilityRow{
			Day: c.dayStr, Capability: k.capability, State: k.state, PathKind: k.pathKind,
			Silent: k.silent, HasReason: k.hasReason, ReasonKind: k.reasonKind,
			Rebuilds: payload.BucketCount(a.rebuilds), Recoveries: payload.BucketCount(a.recoveries),
			Hosts: payload.BucketCount(a.hosts),
		})
	}
	return out, nil
}

type sensorHealthJSON struct {
	Backend          string `json:"backend"`
	Workers          int64  `json:"workers"`
	WorkersAlive     int64  `json:"workersAlive"`
	KernelDrops      int64  `json:"kernelDrops"`
	QueueDrops       int64  `json:"queueDrops"`
	TLSBudgetExhaust int64  `json:"tlsBudgetExhausted"`
	Capabilities     map[string]struct {
		Path  string `json:"path"`
		State string `json:"state"`
	} `json:"capabilities"`
}

func normalizeSensorProblem(p string) string {
	switch p {
	case "":
		return ""
	case "sensor:capture:degraded":
		return "capture_degraded"
	case "sensor:silent":
		return "stale"
	case "sensor:capture:unavailable":
		return "capture_degraded"
	default:
		return "other"
	}
}

// collectionSensors 汇总 sensor 健康快照。
func (c *collector) collectionSensors(ctx context.Context) ([]payload.SensorRow, error) {
	type key struct {
		backend, version, capState, problem string
	}
	type agg struct {
		workers, alive, kernelDrops, queueDrops, tlsBudget, hosts int64
	}
	byKey := map[key]*agg{}
	if err := c.rows(ctx, `SELECT coalesce(sensor_health::text,''), coalesce(sensor_version,''), coalesce(sensor_problem,'')
FROM assets WHERE retired_at IS NULL AND sensor_seen IS NOT NULL AND sensor_health IS NOT NULL`, nil, func(rows *sql.Rows) error {
		var raw, version, problem string
		if err := rows.Scan(&raw, &version, &problem); err != nil {
			return err
		}
		var sh sensorHealthJSON
		if json.Unmarshal([]byte(raw), &sh) != nil {
			return nil
		}
		capState := "unknown"
		if cap, ok := sh.Capabilities["capture"]; ok {
			capState = normalizeCapabilityState(cap.State)
		}
		backend := sh.Backend
		if backend != "afpacket" && backend != "afxdp" {
			backend = "other"
		}
		k := key{backend: backend, version: version, capState: capState, problem: normalizeSensorProblem(problem)}
		a := byKey[k]
		if a == nil {
			a = &agg{}
			byKey[k] = a
		}
		a.workers += sh.Workers
		a.alive += sh.WorkersAlive
		a.kernelDrops += sh.KernelDrops
		a.queueDrops += sh.QueueDrops
		a.tlsBudget += sh.TLSBudgetExhaust
		a.hosts++
		return nil
	}); err != nil {
		return nil, fmt.Errorf("sensor 聚合失败: %w", err)
	}
	keys := make([]key, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.backend != b.backend {
			return a.backend < b.backend
		}
		if a.version != b.version {
			return a.version < b.version
		}
		if a.capState != b.capState {
			return a.capState < b.capState
		}
		return a.problem < b.problem
	})
	out := make([]payload.SensorRow, 0, len(keys))
	for _, k := range keys {
		a := byKey[k]
		ratio := 100.0
		if a.workers > 0 {
			ratio = float64(a.alive) / float64(a.workers) * 100
		} else if a.hosts > 0 {
			ratio = 0
		}
		out = append(out, payload.SensorRow{
			Day: c.dayStr, Backend: k.backend, Version: k.version, CapabilityState: k.capState,
			Workers: payload.BucketCount(a.workers), WorkersAliveRatio: payload.BucketRatio(ratio),
			KernelDrops: payload.BucketCount(a.kernelDrops), QueueDrops: payload.BucketCount(a.queueDrops),
			TLSBudgetExhausted: payload.BucketCount(a.tlsBudget), Problem: k.problem,
			Hosts: payload.BucketCount(a.hosts),
		})
	}
	return out, nil
}

// collectionLiveness 资产在线/失联/健康问题快照。
func (c *collector) collectionLiveness(ctx context.Context) (payload.LivenessRow, error) {
	row := payload.LivenessRow{Day: c.dayStr}
	var silent, retired, parked, healthProblem, clockSkew, dropped, writeBlocked int64
	if err := c.rows(ctx, `SELECT
 count(*) FILTER (WHERE silent_since IS NOT NULL AND retired_at IS NULL),
 count(*) FILTER (WHERE retired_at IS NOT NULL),
 count(*) FILTER (WHERE parked_at IS NOT NULL AND retired_at IS NULL),
 count(*) FILTER (WHERE health_problem IS NOT NULL AND health_problem <> '' AND retired_at IS NULL),
 count(*) FILTER (WHERE health_problem LIKE '%clock_skew%' AND retired_at IS NULL),
 count(*) FILTER (WHERE health_dropped_at IS NOT NULL AND retired_at IS NULL),
 count(*) FILTER (WHERE (collector_health->>'writeBlocked')::boolean IS TRUE AND retired_at IS NULL)
FROM assets`, nil, func(rows *sql.Rows) error {
		return rows.Scan(&silent, &retired, &parked, &healthProblem, &clockSkew, &dropped, &writeBlocked)
	}); err != nil {
		return row, fmt.Errorf("在线状态聚合失败: %w", err)
	}
	row.AssetsSilent = payload.BucketCount(silent)
	row.AssetsRetired = payload.BucketCount(retired)
	row.AssetsParked = payload.BucketCount(parked)
	row.HealthProblemHosts = payload.BucketCount(healthProblem)
	row.ClockSkewHosts = payload.BucketCount(clockSkew)
	row.DroppedEventsHosts = payload.BucketCount(dropped)
	row.WriteBlockedHosts = payload.BucketCount(writeBlocked)
	return row, nil
}

// collectionIngest 进程内摄入计数（昨日运行累计，重启清零）。
func (c *collector) collectionIngest() payload.IngestRow {
	var in IngestCounters
	if c.svc.src.Ingest != nil {
		in = c.svc.src.Ingest()
	}
	return payload.IngestRow{
		Day:           c.dayStr,
		Processed:     payload.BucketCount(in.Processed),
		Duplicates:    payload.BucketCount(in.Duplicates),
		FailedDecode:  payload.BucketCount(in.FailedDecode),
		FailedPoison:  payload.BucketCount(in.FailedPoison),
		FailedProcess: payload.BucketCount(in.FailedProcess),
		DroppedEvents: payload.BucketCount(in.DroppedEvents),
	}
}
