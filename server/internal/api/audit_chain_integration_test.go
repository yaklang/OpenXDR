//go:build integration

package api

import (
	"database/sql"
	"encoding/json"
	"net/http/httptest"
	"os"
	"testing"

	"openxdr/server/internal/audit"
	"openxdr/server/internal/auditchain"
	"openxdr/server/internal/testdb"
)

func TestAuditChainVerificationReport(t *testing.T) {
	ctx, client := testdb.New(t)
	db, err := sql.Open("pgx", os.Getenv("INTEGRATION_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	sealer := &auditchain.Sealer{SQL: db, Key: []byte("fixture")}
	h := asAdmin(AuditChain(db, sealer.Key))
	check := func(sealed, unsealed, broken int) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/api/audit/chain", nil))
		var row struct {
			Enabled, OK                   bool
			SealedSeq, Unsealed, BrokenAt int
			Reason                        string
		}
		if err := json.Unmarshal(w.Body.Bytes(), &row); err != nil || w.Code != 200 || !row.Enabled || row.OK != (broken == 0) || row.SealedSeq != sealed || row.Unsealed != unsealed || row.BrokenAt != broken || (row.Reason == "") != (broken == 0) {
			t.Fatalf("审计报告异常：%d %s", w.Code, w.Body.String())
		}
	}
	check(0, 0, 0)
	for _, action := range []string{"created", "updated", "closed"} {
		audit.System(ctx, client, action, "case", "fixture")
	}
	check(0, 3, 0)
	if n, err := sealer.Seal(ctx); n != 3 || err != nil {
		t.Fatalf("封存 %d 条：%v", n, err)
	}
	audit.System(ctx, client, "new", "case", "fixture")
	check(3, 1, 0)
	if _, err := db.ExecContext(ctx, "UPDATE audit_logs SET detail='fixture-changed' WHERE seq=2"); err != nil {
		t.Fatal(err)
	}
	check(3, 1, 2)
	if _, err := db.ExecContext(ctx, "DELETE FROM audit_logs WHERE seq=1"); err != nil {
		t.Fatal(err)
	}
	check(3, 1, 1)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/audit/chain", nil))
	if w.Code != 500 {
		t.Fatalf("数据库异常返回 HTTP %d", w.Code)
	}
}
