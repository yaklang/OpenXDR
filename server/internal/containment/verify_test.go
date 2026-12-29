package containment

import (
	"testing"
	"time"

	"openxdr/server/ent"
	entcontainment "openxdr/server/ent/containment"
)

func TestJudgeContacts(t *testing.T) {
	from := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	gateway := &ent.Asset{IPAddrs: []string{"10.1.1.100"}}
	at := func(host string, minutes int, counted, answered bool) Contact {
		return Contact{Host: host, Port: 443, Start: from.Add(time.Duration(minutes) * time.Minute), Counted: counted, Answered: answered}
	}
	for name, c := range map[string]struct {
		contacts []Contact
		want     entcontainment.Verify
		note     string
	}{
		"没再来":          {nil, entcontainment.VerifyQuiet, ""},
		"封锁前的连接不算":     {[]Contact{at("10.1.1.100", -1, true, true)}, entcontainment.VerifyQuiet, ""},
		"还在来、没人应答":     {[]Contact{at("10.1.1.100", 1, true, false)}, entcontainment.VerifyBlocked, ""},
		"经网关仍有应答":      {[]Contact{at("10.1.1.7", 1, true, true), at("10.1.1.100", 2, true, true)}, entcontainment.VerifyAnswered, "10.1.1.100:443"},
		"绕过网关":         {[]Contact{at("10.1.1.100", 1, true, false), at("10.1.1.7", 1, true, true)}, entcontainment.VerifyElsewhere, "10.1.1.7:443"},
		"看不出有没有应答":     {[]Contact{at("10.1.1.100", 1, true, false), at("10.1.1.100", 1, false, false)}, entcontainment.VerifyUnknown, "no_counts"},
		"IPv4 映射地址同样认": {[]Contact{at("::ffff:10.1.1.100", 1, true, true)}, entcontainment.VerifyAnswered, "[::ffff:10.1.1.100]:443"},
	} {
		if got, note := judgeContacts(gateway, c.contacts, from); got != c.want || note != c.note {
			t.Errorf("%s：得到 %s %q", name, got, note)
		}
	}
}
