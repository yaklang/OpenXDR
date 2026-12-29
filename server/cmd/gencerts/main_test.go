package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func readArtifact(t *testing.T, dir, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestIssuedIdentities(t *testing.T) {
	dir := t.TempDir()
	if err := run(dir, "collector.example.test", []string{"east", "west", "sensor:north"}); err != nil {
		t.Fatal(err)
	}
	ca, _, err := loadCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	for _, tc := range []struct {
		name, commonName string
		usage            x509.ExtKeyUsage
	}{
		{"server", "collector.example.test", x509.ExtKeyUsageServerAuth},
		{"sensor-north", "sensor:north", x509.ExtKeyUsageClientAuth},
		{"agent-east", "host:east", x509.ExtKeyUsageClientAuth},
		{"agent-west", "host:west", x509.ExtKeyUsageClientAuth},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pair, err := tls.LoadX509KeyPair(filepath.Join(dir, tc.name+".crt"), filepath.Join(dir, tc.name+".key"))
			if err != nil {
				t.Fatal(err)
			}
			leaf := pair.Leaf
			if leaf.Subject.CommonName != tc.commonName || leaf.IsCA {
				t.Fatalf("签发身份异常: %s，CA=%t", leaf.Subject, leaf.IsCA)
			}
			if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{tc.usage}}); err != nil {
				t.Fatal(err)
			}
			if tc.usage == x509.ExtKeyUsageServerAuth {
				for _, host := range []string{tc.commonName, "localhost", "127.0.0.1", "::1"} {
					if err := leaf.VerifyHostname(host); err != nil {
						t.Fatal(err)
					}
				}
			} else if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err == nil {
				t.Fatal("采集端证书被接受为服务端证书")
			}
		})
	}
	t.Run("reissue_for_ip_preserves_trust", func(t *testing.T) {
		original := map[string][]byte{}
		for _, file := range []string{"ca.crt", "ca.key", "command-signing.key"} {
			original[file] = readArtifact(t, dir, file)
		}
		if err := run(dir, "192.0.2.20", nil); err != nil {
			t.Fatal(err)
		}
		for file, before := range original {
			if !bytes.Equal(before, readArtifact(t, dir, file)) {
				t.Fatalf("重签更换了 %s", file)
			}
		}
		pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pair.Leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "192.0.2.20"}); err != nil {
			t.Fatal(err)
		}
		if err := pair.Leaf.VerifyHostname("collector.example.test"); err == nil {
			t.Fatal("重签后仍接受旧地址")
		}
	})
	t.Run("signing_key_format_and_permissions", func(t *testing.T) {
		block, _ := pem.Decode(readArtifact(t, dir, "command-signing.key"))
		if block == nil {
			t.Fatal("签名密钥缺少 PEM 块")
		}
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := k.(ed25519.PrivateKey); !ok {
			t.Fatalf("签名密钥类型 %T", k)
		}
		if runtime.GOOS != "windows" {
			for _, file := range []string{"ca.key", "server.key", "agent-east.key", "agent-west.key", "command-signing.key"} {
				st, err := os.Stat(filepath.Join(dir, file))
				if err != nil {
					t.Fatal(err)
				}
				if st.Mode().Perm()&0077 != 0 {
					t.Errorf("%s 私钥权限过宽: %v", file, st.Mode())
				}
			}
		}
	})
}

func TestIncompleteCAFailsClosed(t *testing.T) {
	for _, files := range [][]string{{"ca.crt"}, {"ca.key"}, {"ca.crt", "ca.key"}} {
		t.Run(strings.Join(files, "_"), func(t *testing.T) {
			dir := t.TempDir()
			for _, name := range files {
				if err := os.WriteFile(filepath.Join(dir, name), []byte("invalid"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := run(dir, "localhost", nil); err == nil {
				t.Fatal("接受了不可用的 CA")
			}
			for _, name := range files {
				if got := string(readArtifact(t, dir, name)); got != "invalid" {
					t.Fatal("失败后覆盖了已有 CA 文件", name)
				}
			}
			if _, err := os.Stat(filepath.Join(dir, "server.crt")); !os.IsNotExist(err) {
				t.Fatal("失败后仍出现服务端证书", err)
			}
		})
	}
}

func TestCollectorName(t *testing.T) {
	for _, tc := range []struct{ arg, file, cn string }{
		{"prod-k8s05", "agent-prod-k8s05", "host:prod-k8s05"},
		{"sensor:gw01", "sensor-gw01", "sensor:gw01"},
	} {
		file, cn, err := collectorName(tc.arg)
		if err != nil || file != tc.file || cn != tc.cn {
			t.Fatalf("签发主体不符：%q, %q, %v", file, cn, err)
		}
	}
	for _, invalid := range []string{"sensor:", "../gw01", "sensor:../gw01"} {
		if _, _, err := collectorName(invalid); err == nil {
			t.Fatalf("应拒绝无效主机名：%q", invalid)
		}
	}
}
