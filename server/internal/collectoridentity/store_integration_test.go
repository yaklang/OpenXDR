//go:build integration

package collectoridentity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"openxdr/server/internal/testdb"
)

func TestCertificateRotationRejectsOldIdentity(t *testing.T) {
	ctx, db := testdb.New(t)
	makeCert := func(serial int64) (*x509.Certificate, []byte) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	old, oldPEM := makeCert(1)
	current, currentPEM := makeCert(2)
	if err := Check(ctx, db, "host", "legacy", old); err != nil {
		t.Fatal(err)
	}
	if err := Set(ctx, db, "host", "node", oldPEM); err != nil {
		t.Fatal(err)
	}
	if err := Check(ctx, db, "host", "node", old); err != nil {
		t.Fatal(err)
	}
	if err := Set(ctx, db, "host", "node", currentPEM); err != nil {
		t.Fatal(err)
	}
	if err := Check(ctx, db, "host", "node", old); err == nil {
		t.Fatal("重新签证后旧身份仍可使用")
	}
	if err := Check(ctx, db, "host", "node", current); err != nil {
		t.Fatal(err)
	}
	if err := db.Setting.UpdateOneID(key("host", "node")).SetValue([]byte(`{}`)).Exec(ctx); err != nil {
		t.Fatal(err)
	}
	if err := Check(ctx, db, "host", "node", current); err == nil {
		t.Fatal("损坏登记不能退回接受旧证书")
	}
}
