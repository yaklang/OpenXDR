// Package collectoridentity 登记在线签发的当前采集端证书，重签后旧证书不能继续访问。
package collectoridentity

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"

	"openxdr/server/ent"
)

func key(kind, host string) string { return "collector_certificate:" + kind + ":" + host }

func Fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// Set 在接入事务内更新允许使用的证书；不存储私钥或证书正文。
func Set(ctx context.Context, db *ent.Client, kind, host string, certPEM []byte) error {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return errors.New("接入证书格式无效")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	value, _ := json.Marshal(Fingerprint(cert))
	id := key(kind, host)
	_, err = db.Setting.Get(ctx, id)
	if ent.IsNotFound(err) {
		return db.Setting.Create().SetID(id).SetValue(value).Exec(ctx)
	}
	if err != nil {
		return err
	}
	return db.Setting.UpdateOneID(id).SetValue(value).Exec(ctx)
}

// Check 老资产首次升级不自动吊销；一旦在线重新签证，只有当前登记证书有效。
// 数据库错误与损坏配置均拒绝，不能降级为接受旧证书。
func Check(ctx context.Context, db *ent.Client, kind, host string, cert *x509.Certificate) error {
	row, err := db.Setting.Get(ctx, key(kind, host))
	if ent.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return errors.New("无法核验采集端证书")
	}
	var expected string
	if json.Unmarshal(row.Value, &expected) != nil || expected == "" || expected != Fingerprint(cert) {
		return errors.New("采集端证书已失效，请使用当前接入身份")
	}
	return nil
}
