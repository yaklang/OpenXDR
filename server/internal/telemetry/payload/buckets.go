package payload

import (
	"math"
	"sort"
)

// 分桶标签。聚合层只出现这些标签，不出现原始计数/时长/令牌数。

// BucketCount 计数分桶。
func BucketCount(n int64) string {
	switch {
	case n <= 0:
		return "0"
	case n == 1:
		return "1"
	case n <= 10:
		return "2-10"
	case n <= 100:
		return "11-100"
	case n <= 1000:
		return "101-1000"
	case n <= 10000:
		return "1001-10000"
	default:
		return "10001+"
	}
}

// BucketMs 毫秒时长分桶。
func BucketMs(ms float64) string {
	switch {
	case ms < 100:
		return "<100"
	case ms < 500:
		return "100-500"
	case ms < 2000:
		return "500-2000"
	case ms < 10000:
		return "2000-10000"
	case ms < 60000:
		return "10000-60000"
	case ms < 300000:
		return "60000-300000"
	default:
		return ">=300000"
	}
}

// BucketTokens 令牌数分桶。
func BucketTokens(n int64) string {
	switch {
	case n < 1000:
		return "<1k"
	case n < 10000:
		return "1k-10k"
	case n < 100000:
		return "10k-100k"
	case n < 1000000:
		return "100k-1M"
	default:
		return ">=1M"
	}
}

// BucketConfidence 置信度（0–100）分桶。
func BucketConfidence(c float64) string {
	switch {
	case c <= 20:
		return "0-20"
	case c <= 40:
		return "21-40"
	case c <= 60:
		return "41-60"
	case c <= 80:
		return "61-80"
	default:
		return "81-100"
	}
}

// BucketRatio 比率（0–100 百分数）分桶。
func BucketRatio(pct float64) string {
	switch {
	case pct <= 0:
		return "0"
	case pct <= 10:
		return "1-10%"
	case pct <= 50:
		return "11-50%"
	case pct <= 90:
		return "51-90%"
	case pct < 100:
		return "91-99%"
	default:
		return "100%"
	}
}

// Percentile 从样本里取分位（线性插值，与 Postgres percentile_cont 近似）；空返回 0。
func Percentile(vals []float64, p float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	s := append([]float64(nil), vals...)
	sort.Float64s(s)
	if len(s) == 1 {
		return s[0]
	}
	pos := p * float64(len(s)-1)
	lo := int(math.Floor(pos))
	hi := int(math.Ceil(pos))
	if lo == hi {
		return s[lo]
	}
	return s[lo] + (s[hi]-s[lo])*(pos-float64(lo))
}

// Mean 取均值；空返回 0。
func Mean(vals []float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	var sum float64
	for _, v := range vals {
		sum += v
	}
	return sum / float64(len(vals))
}
