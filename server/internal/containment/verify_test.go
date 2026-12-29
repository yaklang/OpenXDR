package containment

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	entcontainment "openxdr/server/ent/containment"
)

func TestJudgeContacts(t *testing.T) {
	from := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	gateway := &ent.Asset{ID: uuid.New(), IPAddrs: []string{"10.1.1.100", "10.1.1.99"}}
	hosts := []*ent.Asset{{ID: uuid.New(), IPAddrs: []string{"10.1.1.7", "10.1.1.99"}}, gateway}
	at := func(host string, minutes int, edit ...func(*Contact)) Contact {
		c := Contact{Host: host, Port: 443, Start: from.Add(time.Duration(minutes) * time.Minute), Counted: true, Sent: true}
		for _, f := range edit {
			f(&c)
		}
		return c
	}
	answered := func(c *Contact) { c.Answered = true }
	silent := func(c *Contact) { c.Sent = false }
	uncounted := func(c *Contact) { c.Counted, c.Sent = false, false }
	for name, c := range map[string]struct {
		contacts []Contact
		partial  bool
		want     entcontainment.Verify
		note     string
	}{
		"没再来":          {nil, false, entcontainment.VerifyQuiet, ""},
		"没再来但没列全":      {nil, true, entcontainment.VerifyUnknown, "not_at_gateway"},
		"封锁前的连接不算":     {[]Contact{at("10.1.1.100", -1, answered)}, false, entcontainment.VerifyQuiet, ""},
		"还在来、没人应答":     {[]Contact{at("10.1.1.100", 1)}, true, entcontainment.VerifyBlocked, ""},
		"经网关仍有应答":      {[]Contact{at("10.1.1.7", 1, answered), at("10.1.1.100", 2, answered)}, false, entcontainment.VerifyAnswered, "10.1.1.100:443"},
		"绕过网关":         {[]Contact{at("10.1.1.100", 1), at("10.1.1.7", 1, answered)}, false, entcontainment.VerifyElsewhere, "10.1.1.7:443"},
		"不认识的主机也算绕过":   {[]Contact{at("10.9.9.9", 1, answered)}, false, entcontainment.VerifyElsewhere, "10.9.9.9:443"},
		"看不出有没有应答":     {[]Contact{at("10.1.1.100", 1, uncounted)}, false, entcontainment.VerifyUnknown, "no_counts"},
		"主备共用的地址说不清":   {[]Contact{at("10.1.1.99", 1, answered)}, false, entcontainment.VerifyUnknown, "shared_address"},
		"挡了一条，另一条说不清":  {[]Contact{at("10.1.1.100", 1), at("10.1.1.99", 1, answered)}, false, entcontainment.VerifyUnknown, "shared_address"},
		"共用的地址没人应答":    {[]Contact{at("10.1.1.99", 1)}, false, entcontainment.VerifyBlocked, ""},
		"只有我们往外连":      {[]Contact{at("10.1.1.100", 1, silent)}, false, entcontainment.VerifyUnknown, "not_at_gateway"},
		"只打了别的主机":      {[]Contact{at("10.1.1.7", 1)}, false, entcontainment.VerifyUnknown, "not_at_gateway"},
		"IPv4 映射地址同样认": {[]Contact{at("::ffff:10.1.1.100", 1, answered)}, false, entcontainment.VerifyAnswered, "[::ffff:10.1.1.100]:443"},
	} {
		if got, note := judgeContacts(gateway.ID, hosts, Contacts{Items: c.contacts, Partial: c.partial}, from); got != c.want || note != c.note {
			t.Errorf("%s：得到 %s %q", name, got, note)
		}
	}
}
