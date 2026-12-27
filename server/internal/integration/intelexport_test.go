package integration

import "testing"

func TestETagMatches(t *testing.T) {
	for _, tc := range []struct {
		headers []string
		want    bool
	}{
		{nil, false}, {[]string{`"b"`}, false}, {[]string{`a`}, false},
		{[]string{`"a"`}, true}, {[]string{`W/"a"`}, true}, {[]string{`"b", W/"a"`}, true}, {[]string{`"b"`, `"a"`}, true}, {[]string{"*"}, true},
	} {
		if got := etagMatches(tc.headers, `"a"`); got != tc.want {
			t.Errorf("%q: %v", tc.headers, got)
		}
	}
}
