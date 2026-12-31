package traffic

import (
	"testing"
	"time"

	"openxdr/server/internal/containment"
)

func TestContact(t *testing.T) {
	start := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	const target = "203.0.113.9"
	them, us := map[string]any{"ip": target, "port": int64(4000)}, map[string]any{"ip": "10.1.1.100", "port": int64(443)}
	row := func(src, dst map[string]any, counts map[string]any) map[string]any {
		m := map[string]any{"source": src, "destination": dst, "start": start, "end": start.Add(time.Minute)}
		for k, v := range counts {
			m[k] = v
		}
		return m
	}
	packets := func(to, back int64) map[string]any {
		return map[string]any{"packetsToDestination": to, "packetsToSource": back}
	}
	want := func(counted, sent, answered bool) containment.Contact {
		return containment.Contact{Host: "10.1.1.100", Port: 443, Start: start, End: start.Add(time.Minute), Counted: counted, Sent: sent, Answered: answered}
	}
	for name, c := range map[string]struct {
		row  map[string]any
		want containment.Contact
	}{
		"没应答":       {row(them, us, packets(3, 0)), want(true, true, false)},
		"有应答":       {row(them, us, packets(3, 2)), want(true, true, true)},
		"方向记反也一样":   {row(us, them, packets(2, 3)), want(true, true, true)},
		"只有字节数":     {row(them, us, map[string]any{"bytesToDestination": int64(60), "bytesToSource": int64(0)}), want(true, true, false)},
		"只有我们往外连":   {row(us, them, packets(3, 0)), want(true, false, false)},
		"没给数量":      {row(them, us, nil), want(false, false, false)},
		"只给一个方向看不出": {row(them, us, map[string]any{"packetsToDestination": int64(3)}), want(false, false, false)},
	} {
		if got := contact(c.row, target); got != c.want {
			t.Errorf("%s：得到 %+v", name, got)
		}
	}
}
