package commandgate

import (
	"slices"
	"testing"
)

// 看着像查询、其实会写的用法：长选项缩写、从标准输入加载、不带选项的位置参数
func TestReadOnlyRejectsHiddenWrites(t *testing.T) {
	for _, cmd := range []string{
		"echo kernel.core_pattern=x | sysctl --l -", "echo kernel.core_pattern=x | sysctl --loa -", "printf 'a=1' | sysctl --l /dev/stdin",
		"sysctl --load=/tmp/x", "sysctl --l=/tmp/x", "sysctl --sys", "sysctl --syst", "sysctl --system", "sysctl --w kernel.x", "sysctl -ep", "sysctl -qw kernel.x",
		"date 010100002026", "date -u 01010000", "date 0101000026.30", "date --se 2026-01-01",
		"hostname --file=/tmp/x", "hostname --fi=/tmp/x", "hostname -F/tmp/x", "hostname -b",
		"lastlog --clear -u root", "lastlog --cl -u root", "lastlog -S -u root",
		// 没加引号的命令替换会按空格拆成多个参数，能带出 -C；正常的列用户写法分不开，一并拒绝
		"lastlog -u $(echo root -C)", `lastlog -u $(getent passwd | awk -F: '$3>=1000{printf "%s,",$1}')`,
		"journalctl --cursor-file=/tmp/x", "journalctl --cursor-f=/tmp/x", "file --compile -m /tmp/x", "file --comp", "file -C -m /tmp/x",
		"lsof -Db/tmp/x", "lsof -nDb/tmp/x", "lsof -nPD b",
	} {
		if ReadOnly(cmd) {
			t.Errorf("会写，不能判成只读：%q", cmd)
		}
	}
	for _, cmd := range []string{
		"sysctl -a", "sysctl kernel.core_pattern", "sysctl -n vm.swappiness", "sysctl --pattern net -a", "sysctl -qe vm.swappiness", "sysctl --values vm.swappiness",
		"date", "date +%F", "date -u +%s", "date -d 20260101 +%F", "date --date 20260101", "date -d '1 hour ago' '+%F %T'", "hostname", "hostname -f", "hostname -I",
		"lastlog", "lastlog -u root", "lastlog -t 7", "journalctl -u ssh --since today", "journalctl --after-cursor=x", "file /bin/ls", "file -b /bin/ls",
		"lsof -iUDP:53", "lsof -nP -iTCP -sTCP:LISTEN", "lsof -p 1", "lsof -nPiUDP", "lsof /var/log/syslog",
	} {
		if !ReadOnly(cmd) {
			t.Errorf("只读命令被误拦：%q", cmd)
		}
	}
}

func TestKernelDeny(t *testing.T) {
	hit := func(cmd string) bool {
		return slices.ContainsFunc(kernelDeny, func(p string) bool {
			ok, err := Search(p, cmd)
			if err != nil {
				t.Fatal(err)
			}
			return ok
		})
	}
	for _, cmd := range []string{
		"sysctl -w kernel.core_pattern=x", "sysctl kernel.core_pattern=x", "sudo sysctl -p", "/usr/sbin/sysctl -p/tmp/x", "echo a=1 | sysctl --l -", "echo a=1 | sysctl --loa -",
		"sysctl --sys", "sysctl -qw a=1", "echo x > /proc/sys/kernel/core_pattern", "echo x >>/proc/sys/kernel/core_pattern", "echo x | tee -a /proc/sys/vm/swappiness", "sh -c 'sysctl -p'",
	} {
		if !hit(cmd) {
			t.Errorf("应送审：%q", cmd)
		}
	}
	for _, cmd := range []string{
		"sysctl -a", "sysctl -n vm.swappiness", "sysctl -a | grep swappiness=", "sysctl --pattern net -a", "sysctl --values vm.swappiness", "cat /proc/sys/kernel/core_pattern",
		"grep sysctl /etc/fstab", "man sysctl", "cat /proc/sys/vm/swappiness > /dev/null", "systemctl status systemd-sysctl",
	} {
		if hit(cmd) {
			t.Errorf("只看不改，不该送审：%q", cmd)
		}
	}
	for _, p := range kernelDeny {
		if !slices.Contains(DefaultAIDeny, p) || !slices.Contains(defaultsAdded[len(defaultsAdded)-1], p) {
			t.Errorf("新组与已有组都应带上：%q", p)
		}
	}
}
