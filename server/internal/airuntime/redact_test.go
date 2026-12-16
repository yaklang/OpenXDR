package airuntime

import (
	"strings"
	"testing"
)

func TestRedactSecretTextVariants(t *testing.T) {
	cases := []struct {
		name   string
		in     string
		secret string // 脱敏后不得出现
		keep   string // 脱敏后应保留（键名、前缀等），为空不检查
	}{
		{"json_password", `{"password": "x"}`, `"x"`, `"password"`},
		{"json_password_compact", `{"user":"root","password":"hunter2"}`, "hunter2", `"user":"root"`},
		{"aws_secret_access_key", "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "wJalrXUtnFEMI", "AWS_SECRET_ACCESS_KEY="},
		{"db_pass", "DB_PASS=s3cr3t", "s3cr3t", "DB_PASS="},
		{"mysql_inline_p", "mysql -uroot -pSECRETPW -h 10.0.0.1 app", "SECRETPW", "-h 10.0.0.1"},
		{"mysqldump_quoted_p", "mysqldump -u root -p'my secret pw' db", "my secret pw", "mysqldump -u root"},
		{"quoted_password_with_spaces", `password="correct horse battery staple"`, "horse battery", "password="},
		{"single_quoted_password_with_spaces", `db_password: 'two words'`, "two words", "db_password"},
		{"authorization_token_scheme", "Authorization: Token 9944b09199c62bcf9418ad846dd0e4bbdfc6ee4b", "9944b09199c62bcf", "Authorization:"},
		{"authorization_digest", `Authorization: Digest username="admin", response="6629fae49393a05397450978507c4ef1"`, "6629fae49393a053", "Authorization:"},
		{"authorization_json", `{"Authorization": "Token abcdef", "host": "a"}`, "abcdef", `"host": "a"`},
		{"pgp_private_key_block", "-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBGPGPBODY\n-----END PGP PRIVATE KEY BLOCK-----\nafter", "GPGPBODY", "after"},
		{"pgp_private_key_block_truncated", "-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBGPGPBODY", "GPGPBODY", ""},
		{"fullwidth_colon_password", "数据库密码：Zx9!qwerty", "Zx9!qwerty", "数据库密码："},
		{"halfwidth_colon_chinese", "口令: abc12345", "abc12345", "口令"},
		{"github_classic_token", "token ghp_16C7e42F292c6912E7710c838347Ae178B4a in log", "ghp_16C7e42F292c6912E7710c838347Ae178B4a", "in log"},
		{"github_fine_grained_token", "use github_pat_11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz now", "github_pat_11ABCDEFG", "now"},
		{"shadow_sha512", "root:$6$rounds=5000$saltsalt$Uu0Hk3fKj7Qw9vLmN2pR4sT6xYz8aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789ab:19000:0:99999:7:::", "saltsalt$Uu0Hk3fKj7Qw9", "root:"},
		{"shadow_yescrypt", "kei:$y$j9T$abcdefghijk$0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefg:19500:0:99999:7:::", "0123456789ABCDEFG", "kei:"},
		{"bearer", "Authorization: Bearer abcdef1234567890", "abcdef1234567890", ""},
		{"url_credentials", "postgres://admin:superpass123@db.internal:5432/prod", "superpass123", "db.internal"},
		{"api_key", "api_key=sk_live_987654321", "sk_live_987654321", "api_key="},
		{"sshpass", "sshpass -p hunter2 ssh root@10.0.0.1", "hunter2", "ssh root@10.0.0.1"},
		{"curl_user", "curl -u admin:hunter2 https://h/api", "hunter2", "admin:"},
		{"redis_cli_a", "redis-cli -h 10.0.0.2 -a hunter2 info", "hunter2", "info"},
		{"json_escaped_quote", `{"password":"ab\"cdef","user":"u"}`, "cdef", `"user":"u"`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := RedactSecretText(c.in)
			if strings.Contains(got, c.secret) {
				t.Fatalf("未脱敏：%q -> %q", c.in, got)
			}
			if !strings.Contains(got, "[REDACTED]") {
				t.Fatalf("缺少脱敏标记：%q", got)
			}
			if c.keep != "" && !strings.Contains(got, c.keep) {
				t.Fatalf("误伤了不该脱敏的部分 %q：%q", c.keep, got)
			}
		})
	}
}

// 普通文本不应被误伤。
func TestRedactSecretTextLeavesBenignText(t *testing.T) {
	for _, in := range []string{
		"mysql -uroot -P 3306 -h db app",
		"input_tokens: 1200, passed: 3",
		"价格 $5 与 $6 之间",
		"process curl exited 0",
	} {
		if got := RedactSecretText(in); got != in {
			t.Fatalf("普通文本被误改：%q -> %q", in, got)
		}
	}
}

func TestRedactSensitiveMapKeyNames(t *testing.T) {
	got := redactSensitiveMap(map[string]any{"passphrase": "p1", "privateKey": "p2", "x-api-key": "p3", "accessKey": "p4", "host": "h"})
	for _, k := range []string{"passphrase", "privateKey", "x-api-key", "accessKey"} {
		if got[k] != "[REDACTED]" {
			t.Fatalf("%s 未脱敏: %v", k, got[k])
		}
	}
	if got["host"] != "h" {
		t.Fatalf("误伤普通键: %v", got["host"])
	}
}
