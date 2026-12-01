package sshkeys

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
)

func TestRemovalCommandRemovesOnlyMatchingFingerprintAndRejectsSymlink(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("本机未安装 ssh-keygen，跳过命令执行验证")
	}

	fpTarget := "SHA256:NcQW5HBTfu9BcEAE6Fv50H5od9G7TfPoVJ1Cnb/jqLQ"
	keyTarget := "AAAAC3NzaC1lZDI1NTE5AAAAIBEREhMUFRYXGBkaGxwdHh8REhMUFRYXGBkaGxwdHh8R"
	keyKeep := "AAAAC3NzaC1lZDI1NTE5AAAAICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg"

	dir := t.TempDir()
	akFile := filepath.Join(dir, "authorized_keys")
	initial := strings.Join([]string{
		"# keep comment",
		`from="10.1.1.1,10.1.1.2",command="echo ssh-ed25519 fake" ssh-ed25519 ` + keyTarget + ` attacker@evil`,
		`ssh-ed25519 ` + keyKeep + ` admin@workstation`,
		"",
	}, "\n")
	if err := os.WriteFile(akFile, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	cmdStr, err := RemovalCommand(akFile, fpTarget)
	if err != nil {
		t.Fatalf("生成移除命令失败: %v", err)
	}
	if out, err := exec.Command("sh", "-c", cmdStr).CombinedOutput(); err != nil {
		t.Fatalf("执行移除命令失败: %v, out=%s", err, string(out))
	}

	after, err := os.ReadFile(akFile)
	if err != nil {
		t.Fatal(err)
	}
	got := string(after)
	if strings.Contains(got, keyTarget) {
		t.Fatalf("目标钥匙未被移除: %s", got)
	}
	if !strings.Contains(got, keyKeep) || !strings.Contains(got, "# keep comment") {
		t.Fatalf("误伤了同文件的其他合法钥匙或注释: %s", got)
	}
	st, err := os.Stat(akFile)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("文件权限改变: got %o, want 0600", st.Mode().Perm())
	}

	// 再次执行应因找不到该指纹而非零退出，且不破坏原文件
	if err := exec.Command("sh", "-c", cmdStr).Run(); err == nil {
		t.Fatal("重复移除不存在的指纹应当返回非零退出码")
	}

	// 符号链接必须拒绝执行
	sym := filepath.Join(dir, "symlink_keys")
	if err := os.Symlink(akFile, sym); err != nil {
		t.Fatal(err)
	}
	symCmd, err := RemovalCommand(sym, fpTarget)
	if err != nil {
		t.Fatal(err)
	}
	if err := exec.Command("sh", "-c", symCmd).Run(); err == nil {
		t.Fatal("指向文件的符号链接必须拒绝修改")
	}
}

// 授权文件所在目录别人可写时（如用户自己的 ~/.ssh），临时目录必须落到同文件系统、整链不可被他人改写的上级目录里
func TestRemovalCommandTempDirAvoidsWritableDirs(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("本机未安装 ssh-keygen，跳过命令执行验证")
	}
	realMktemp, err := exec.LookPath("mktemp")
	if err != nil {
		t.Skip("本机没有 mktemp")
	}
	root := t.TempDir()
	if err := os.Chmod(root, 0o755); err != nil { // 不受 umask 影响：上级只有自己能写
		t.Fatal(err)
	}
	open := filepath.Join(root, "home")
	if err := os.Mkdir(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	akFile := filepath.Join(open, "authorized_keys")
	key := "AAAAC3NzaC1lZDI1NTE5AAAAIBEREhMUFRYXGBkaGxwdHh8REhMUFRYXGBkaGxwdHh8R"
	if err := os.WriteFile(akFile, []byte("ssh-ed25519 "+key+" x@y\n# keep\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	// 包一层 mktemp 记下实际建临时目录的位置
	bin := t.TempDir()
	log := filepath.Join(bin, "log")
	if err := os.WriteFile(filepath.Join(bin, "mktemp"), []byte("#!/bin/sh\nprintf '%s\\n' \"$*\" >>'"+log+"'\nexec '"+realMktemp+"' \"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmdStr, err := RemovalCommand(akFile, "SHA256:NcQW5HBTfu9BcEAE6Fv50H5od9G7TfPoVJ1Cnb/jqLQ")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", cmdStr)
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("执行移除命令失败: %v, out=%s", err, out)
	}
	used, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	if want := "-d " + root + "/.openxdr-sshkeys."; !strings.HasPrefix(string(used), want) {
		t.Fatalf("临时目录位置不对：%q，应以 %q 开头", used, want)
	}
	got, _ := os.ReadFile(akFile)
	if strings.Contains(string(got), key) || !strings.Contains(string(got), "# keep") {
		t.Fatalf("移除结果不对：%s", got)
	}
	if st, _ := os.Stat(akFile); st.Mode().Perm() != 0o640 {
		t.Fatalf("文件权限改变：%o", st.Mode().Perm())
	}
	if left, _ := filepath.Glob(filepath.Join(root, ".openxdr-sshkeys.*")); len(left) != 0 {
		t.Fatalf("临时目录未清理：%v", left)
	}
}

func TestRemovalCommandValidation(t *testing.T) {
	validFP := "SHA256:SQfC+vTbLURn9cTkVxIS8fGQ3FKNAJWeB0o139+gV4M"
	if _, err := RemovalCommand("relative/path", validFP); err == nil {
		t.Fatal("相对路径应拒绝")
	}
	if _, err := RemovalCommand("/root/.ssh/authorized_keys\nrm -rf /", validFP); err == nil {
		t.Fatal("含换行的路径应拒绝")
	}
	if _, err := RemovalCommand("/root/.ssh/authorized_keys", "MD5:aa:bb"); err == nil {
		t.Fatal("非 SHA256 指纹应拒绝")
	}
}

func TestMatchKeyFactSpecificity(t *testing.T) {
	fp := "SHA256:SQfC+vTbLURn9cTkVxIS8fGQ3FKNAJWeB0o139+gV4M"
	assetA := uuid.New()
	assetB := uuid.New()
	group1 := uuid.New()
	group2 := uuid.New()

	fGlobal := &ent.Fact{ID: uuid.New(), Kind: "key", Subject: fp, Content: "global"}
	fGroup1 := &ent.Fact{ID: uuid.New(), Kind: "key", Subject: fp, GroupID: &group1, Content: "group1"}
	fAssetA := &ent.Fact{ID: uuid.New(), Kind: "key", Subject: fp, AssetID: &assetA, GroupID: &group1, Content: "assetA"}

	candidates := []*ent.Fact{fGlobal, fGroup1, fAssetA}

	if got := matchKeyFact(candidates, fp, assetA, &group1); got != fAssetA {
		t.Fatalf("应优先匹配单资产级事实，got=%v", got)
	}
	if got := matchKeyFact(candidates, fp, assetB, &group1); got != fGroup1 {
		t.Fatalf("同组其他资产应匹配组级事实，got=%v", got)
	}
	if got := matchKeyFact(candidates, fp, assetB, &group2); got != fGlobal {
		t.Fatalf("其他组资产应回退全局事实，got=%v", got)
	}
}

func TestSnapshotUnchangedAndStatementTimeout(t *testing.T) {
	const fp = "SHA256:SQfC+vTbLURn9cTkVxIS8fGQ3FKNAJWeB0o139+gV4M"
	base := &ent.SSHKeyBaseline{
		AuthorizedKeysCommand:     "/usr/local/bin/keys %u",
		AuthorizedKeysCommandUser: "nobody",
	}
	present := []*ent.SSHKeyObservation{
		{
			Account:     "root",
			FilePath:    "/root/.ssh/authorized_keys",
			KeyType:     "ssh-ed25519",
			Fingerprint: fp,
			Comment:     "kei@foghaven",
			Options:     nil,
			Present:     true,
		},
	}
	cleaned := []sanitizedKey{
		{
			tupleKey: tupleKey{
				account:     "root",
				filePath:    "/root/.ssh/authorized_keys",
				fingerprint: fp,
			},
			keyType: "ssh-ed25519",
			comment: "kei@foghaven",
			options: []string{},
		},
	}
	if !snapshotUnchanged(base, present, cleaned, "/usr/local/bin/keys %u", "nobody") {
		t.Fatal("相同钥匙与 AuthorizedKeysCommand 应判定为未变更")
	}
	if snapshotUnchanged(base, present, cleaned, "", "") {
		t.Fatal("AuthorizedKeysCommand 变化应判定为已变更")
	}
	cleaned[0].options = []string{"no-pty"}
	if snapshotUnchanged(base, present, cleaned, "/usr/local/bin/keys %u", "nobody") {
		t.Fatal("钥匙选项变化应判定为已变更")
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := statementTimeoutMillis(canceledCtx, 10*time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("已取消 ctx 应返回 context.Canceled, got=%v", err)
	}

	shortCtx, shortCancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer shortCancel()
	ms, err := statementTimeoutMillis(shortCtx, 10*time.Second)
	if err != nil || ms <= 0 || ms > 250 {
		t.Fatalf("statement_timeout 应收敛到 ctx 剩余时间: ms=%d err=%v", ms, err)
	}
}

func TestCompareKeyRowsStrictWeakOrdering(t *testing.T) {
	t1 := time.Date(2026, 11, 10, 10, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 11, 12, 10, 0, 0, 0, time.UTC)
	rows := []KeyRow{
		{UsageStatus: "active", LastLoginAt: &t2, ClaimStatus: "claimed", Hostname: "b", Account: "root", Fingerprint: "SHA256:1"},
		{UsageStatus: "active", LastLoginAt: &t1, ClaimStatus: "unclaimed", Hostname: "a", Account: "root", Fingerprint: "SHA256:2"},
		{UsageStatus: "active", LastLoginAt: nil, ClaimStatus: "unclaimed", Hostname: "a", Account: "root", Fingerprint: "SHA256:3"},
		{UsageStatus: "idle", LastLoginAt: &t1, ClaimStatus: "unclaimed", Hostname: "c", Account: "root", Fingerprint: "SHA256:4"},
		{UsageStatus: "idle", LastLoginAt: nil, ClaimStatus: "claimed", Hostname: "a", Account: "root", Fingerprint: "SHA256:5"},
		{UsageStatus: "idle", LastLoginAt: &t2, ClaimStatus: "claimed", Hostname: "b", Account: "root", Fingerprint: "SHA256:6"},
		{UsageStatus: "idle", LastLoginAt: nil, ClaimStatus: "unclaimed", Hostname: "b", Account: "root", Fingerprint: "SHA256:7"},
	}

	// 验证严格弱序：反自反、反对称与传递性
	for i, a := range rows {
		if c := compareKeyRows(a, a); c != 0 {
			t.Fatalf("违反反自反性: i=%d cmp=%d", i, c)
		}
		for j, b := range rows {
			ab := compareKeyRows(a, b)
			ba := compareKeyRows(b, a)
			if ab != -ba {
				t.Fatalf("违反反对称性: (%d,%d) ab=%d ba=%d", i, j, ab, ba)
			}
			for k, c := range rows {
				bc := compareKeyRows(b, c)
				ac := compareKeyRows(a, c)
				if ab < 0 && bc < 0 && !(ac < 0) {
					t.Fatalf("违反传递性: (%d < %d < %d) 但 cmp(%d,%d)=%d", i, j, k, i, k, ac)
				}
				if ab == 0 && bc == 0 && ac != 0 {
					t.Fatalf("违反等价传递性: (%d == %d == %d) 但 cmp(%d,%d)=%d", i, j, k, i, k, ac)
				}
			}
		}
	}

	sorted := slices.Clone(rows)
	slices.SortFunc(sorted, compareKeyRows)
	// 预期顺序：active 按最近登录倒序（t2 -> t1 -> nil），idle 按 unclaimed 先于 claimed，再按主机名排（不因 idle 的 LastLoginAt 乱序）
	wantFPs := []string{"SHA256:1", "SHA256:2", "SHA256:3", "SHA256:7", "SHA256:4", "SHA256:5", "SHA256:6"}
	gotFPs := make([]string, len(sorted))
	for i, r := range sorted {
		gotFPs[i] = r.Fingerprint
	}
	if !slices.Equal(gotFPs, wantFPs) {
		t.Fatalf("排序结果不符: got=%v want=%v", gotFPs, wantFPs)
	}
}
