//go:build integration

package automation

import (
	"encoding/json"
	"testing"
)

// 看过连接器内容得出的良性不能让一把钥匙自动登记成已知自动化
func TestAutoIgnoresExternalEvidence(t *testing.T) {
	w := newWorld(t)
	clean := session("ops", "10.66.1.36", "publickey", fpN(1))
	tainted := session("ops", "10.66.1.37", "publickey", fpN(2))
	for _, ls := range []string{clean, tainted} {
		w.logins(3, 8, ls)
		for range 3 {
			inc := w.incident("triaged", "benign", "", "")
			if ls == tainted {
				w.db.Incident.UpdateOneID(inc).SetAiVerdict(json.RawMessage(`{"verdict":"benign","external_evidence":true}`)).ExecX(w.ctx)
			}
			w.alert(ls, 3, &inc, nil, false)
		}
	}
	w.sweep(w.base)
	if w.autoRow(fpN(1)) == nil {
		t.Fatal("对照组应自动识别")
	}
	if w.autoRow(fpN(2)) != nil {
		t.Fatal("外部内容影响过的良性不应作数")
	}
}
