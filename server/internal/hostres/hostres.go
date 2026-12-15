// Package hostres 主机资源指标（选配）：agent 随健康上报带来的资源样本的校验，以及对外视图的过期判定。
// 样本只存资产上最新一份，不写 events；阈值告警由接入方自己做。
package hostres

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	maxDisks = 64
	maxMount = 512
	maxFS    = 32
	// 前端与接入方用 JSON number 读字节数，超过 2^53 就失真
	safeInteger = 1<<53 - 1
	// 采样时刻与健康快照时刻的最大偏差
	maxSkew = 10 * time.Minute
	// StaleAfter 样本超过这个时长没更新即视为过期
	StaleAfter = 5 * time.Minute
)

// Disk 一个本地文件系统的容量。
type Disk struct {
	Mount          string `json:"mount"`
	FS             string `json:"fs"`
	TotalBytes     uint64 `json:"totalBytes"`
	AvailableBytes uint64 `json:"availableBytes"`
}

// Sample agent 上报的一份资源样本。cpuPercent 首个样本可省略，load* 只有 Linux 有。
type Sample struct {
	SampledUnixMs     int64    `json:"sampledUnixMs"`
	CPUPercent        *float64 `json:"cpuPercent,omitempty"`
	Load1             *float64 `json:"load1,omitempty"`
	Load5             *float64 `json:"load5,omitempty"`
	Load15            *float64 `json:"load15,omitempty"`
	MemTotalBytes     uint64   `json:"memTotalBytes"`
	MemAvailableBytes uint64   `json:"memAvailableBytes"`
	SwapTotalBytes    uint64   `json:"swapTotalBytes"`
	SwapUsedBytes     uint64   `json:"swapUsedBytes"`
	UptimeSecs        uint64   `json:"uptimeSecs"`
	Disks             []Disk   `json:"disks"`
}

// Parse 严格解析一份样本：不认识的字段、类型不符（含负数）、越界一律报错，调用方整份丢弃。
// raw 为空或 null 表示没带样本，返回 nil, nil。
func Parse(raw json.RawMessage, reportedMs int64) (*Sample, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var s *Sample
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&s) != nil || decoder.Decode(new(any)) != io.EOF {
		return nil, errors.New("资源样本格式无效")
	}
	if s == nil {
		return nil, nil
	}
	if err := s.check(reportedMs); err != nil {
		return nil, err
	}
	if s.Disks == nil {
		s.Disks = []Disk{}
	}
	return s, nil
}

func (s *Sample) check(reportedMs int64) error {
	if d := time.Duration(s.SampledUnixMs-reportedMs) * time.Millisecond; d > maxSkew || d < -maxSkew {
		return errors.New("采样时刻与上报时刻相差超过 10 分钟")
	}
	if s.CPUPercent != nil && (*s.CPUPercent < 0 || *s.CPUPercent > 100) {
		return errors.New("cpuPercent 不在 0–100")
	}
	for _, load := range []*float64{s.Load1, s.Load5, s.Load15} {
		if load != nil && *load < 0 {
			return errors.New("负载为负数")
		}
	}
	if !bounded(s.MemTotalBytes, s.MemAvailableBytes) || !bounded(s.SwapTotalBytes, s.SwapUsedBytes) || s.UptimeSecs > safeInteger {
		return errors.New("内存或交换区字段越界")
	}
	if len(s.Disks) > maxDisks {
		return errors.New("磁盘超过 64 项")
	}
	for _, d := range s.Disks {
		if d.Mount == "" || len(d.Mount) > maxMount || len(d.FS) > maxFS || !printable(d.Mount) || !printable(d.FS) {
			return errors.New("磁盘挂载点或文件系统名无效")
		}
		if !bounded(d.TotalBytes, d.AvailableBytes) {
			return errors.New("磁盘容量越界")
		}
	}
	return nil
}

// bounded 总量不超过安全整数，部分不超过总量
func bounded(total, part uint64) bool {
	return total <= safeInteger && part <= total
}

func printable(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// View 对外视图：样本原样加 stale（样本超过 5 分钟没更新为 true，由 server 计算）。
type View struct {
	Sample
	Stale bool `json:"stale"`
}

// ViewOf 从资产上存的样本生成对外视图；没有样本时为 nil。
func ViewOf(raw json.RawMessage, now time.Time) *View {
	var s *Sample
	if json.Unmarshal(raw, &s) != nil || s == nil {
		return nil
	}
	return &View{*s, now.Sub(time.UnixMilli(s.SampledUnixMs)) > StaleAfter}
}
