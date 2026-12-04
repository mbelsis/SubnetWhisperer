"""
Incident-investigation starter actions (read-only, run as root).

They help a security team find signs of a break-in across many servers: run them
with run_action_on_hosts on a group, then correlate the batches with the
analyze_batches MCP tool (ir_analysis.py).

Output conventions
- "== title" starts a section; human lines start with OK, WARN, FAIL or INFO.
- Facts for correlation are records:  REC<TAB>kind<TAB>key=value<TAB>...
  (see ir_analysis.py for the kinds and fields). "flag=" lists suspicious
  properties found on the server (deleted_exe, fake_kthread, uid0, ...).

Rules for these scripts
- One line each (newlines are refused in commands), at most MAX_TEMPLATE_LENGTH.
- Read-only: nothing is changed, killed or restarted.
- {{ }} are literal braces (awk programs, ${var}); there are no parameters
  besides the declared ones.
- Never print secrets: no key material, no password hashes, no file contents of
  protected places except matching lines that are evidence (sudoers NOPASSWD
  lines, suspicious history commands). Output is masked like all output.
- Paths the default deny policy protects are written literally and declared in
  policy_exempt_paths, so the exemption is visible to the admin.
"""


def _script(*parts):
    return ' '.join(p.strip() for p in parts)


_CATEGORY = 'Incident investigation'
_NOTE = (' Read-only; runs as root; changes nothing. Prints REC records for analyze_batches: run it with '
         'run_action_on_hosts on a group, then pass the batch_id to analyze_batches.')

# sudo logs the full command line of every action, so log searches would find their own grep
# patterns. These lines are dropped: continuation lines, and sh -c commands that start like ours.
_DROP_OWN = "grep -vE '[(]command continued[)]|COMMAND=[^ ]*sh -c .*echo \"== '"

# Text of the SSH/auth log into $L, its description into $src. Uses the journal when it has
# entries, else the first of auth.log / secure / messages / syslog (with its .1 rotation).
_AUTH_LOG = _script(
    'if command -v journalctl >/dev/null 2>&1 && [ -n "$(journalctl -q -n 1 2>/dev/null)" ]; then',
    'src="journal, last $h hours"; L=$(journalctl -q --no-pager -o short-iso --since "-${{h}}h" 2>/dev/null);',
    'else src=""; for f in /var/log/auth.log /var/log/secure /var/log/messages /var/log/syslog; do',
    'if [ -r "$f" ]; then src="$f (+ .1), last 200000 lines"; L=$(cat "$f.1" "$f" 2>/dev/null | tail -n 200000); break; fi; done; fi;',
    'if [ -z "$src" ]; then echo "INFO no auth log found (no journal entries, auth.log, secure, messages or syslog)"; fi;',
    'L=$(printf "%s\\n" "$L" | ' + _DROP_OWN + ');',
)

# All log text of the last $d days (journal or the usual files) into $G, for tampering checks
_ALL_LOGS = _script(
    'if command -v journalctl >/dev/null 2>&1 && [ -n "$(journalctl -q -n 1 2>/dev/null)" ]; then',
    'G=$(journalctl -q --no-pager -o short-iso --since "-${{d}}d" 2>/dev/null);',
    'else G=$(cat /var/log/auth.log /var/log/secure /var/log/syslog /var/log/messages /var/log/audit/audit.log 2>/dev/null | tail -n 300000); fi;',
    'G=$(printf "%s\\n" "$G" | ' + _DROP_OWN + ');',
)

_IR_PROCESSES = _script(
    'echo "== processes (one record per program; suspicious ones always)";',
    'P=$(echo /proc/[0-9]*); pids=$(ps -e -o pid= 2>/dev/null | tr -d " ");',
    '{{ for p in $P; do pid=${{p#/proc/}}; exe=$(readlink "$p/exe" 2>/dev/null) || continue;',
    'comm=$(cat "$p/comm" 2>/dev/null); args=$(tr "\\000" " " < "$p/cmdline" 2>/dev/null | cut -c1-160);',
    'u=$(stat -c %U "$p" 2>/dev/null || echo "?"); f="";',
    '[ "${{exe% (deleted)}}" != "$exe" ] && f="$f,deleted_exe";',
    "printf '%s' \"$exe\" | grep -qE '^(/tmp|/dev/shm|/var/tmp|/run/user)/|/\\.[^/]' && f=\"$f,tmp_exe\";",
    "printf '%s' \"$args\" | grep -q '^\\[' && f=\"$f,fake_kthread\";",
    'tr "\\000" "\\n" < "$p/environ" 2>/dev/null | grep -q "^LD_PRELOAD=" && f="$f,ld_preload_env";',
    "if [ -n \"$pids\" ] && ! printf '%s\\n' \"$pids\" | grep -qx \"$pid\"; then f=\"$f,hidden_proc\"; fi;",
    "printf 'REC\\tproc\\tpid=%s\\tuser=%s\\tcomm=%s\\texe=%s\\tflag=%s\\targs=%s\\n' \"$pid\" \"$u\" \"$comm\" \"${{exe% (deleted)}}\" \"${{f#,}}\" \"$args\";",
    "done; }} | awk -F'\\t' '$7 != \"flag=\" || !seen[$6]++';",
    'echo "== preload";',
    'if [ -s /etc/ld.so.preload ]; then echo "FAIL /etc/ld.so.preload is not empty:"; cat /etc/ld.so.preload;',
    "while read -r x; do printf 'REC\\tpersist\\tpath=/etc/ld.so.preload\\ttarget=%s\\tflag=preload\\n' \"$x\"; done < /etc/ld.so.preload;",
    'else echo "OK /etc/ld.so.preload empty or absent"; fi;',
    'echo "== top CPU";',
    'ps -eo pid,user,pcpu,pmem,etime,args --sort=-pcpu 2>/dev/null | head -n 12 | cut -c1-200 || ps | head -n 12',
)

_SHELLS = 'sh|bash|dash|zsh|ksh|ash|busybox|python[0-9.]*|perl|ruby|php[0-9.]*|nc|ncat|netcat|socat|telnet|node'
_MINER_PORTS = '3333|4444|5555|6666|7777|8888|9999|14433|14444|45560|45700|1337|31337'
_IR_NETWORK = _script(
    'echo "== listening sockets";',
    'if command -v ss >/dev/null 2>&1; then',
    "ss -Htulpn 2>/dev/null | awk '{{a = $5; p = a; sub(/.*:/, \"\", p); sub(/:[^:]*$/, \"\", a); if (a == \"127.0.0.11\") next;",
    'n = \"\"; if (match($0, /\\(\\(\"[^\"]+\"/)) n = substr($0, RSTART + 3, RLENGTH - 4);',
    'f = (n ~ /^(' + _SHELLS + ')$/) ? \"shell_socket\" : \"\";',
    'printf \"REC\\tlisten\\tproto=%s\\tport=%s\\taddr=%s\\tproc=%s\\tflag=%s\\n\", $1, p, a, n, f}}\';',
    "echo \"== established connections\"; ss -Htnp state established 2>/dev/null | awk '{{l = $3; r = $4; rp = r; sub(/.*:/, \"\", rp); ra = r; sub(/:[^:]*$/, \"\", ra);",
    'n = \"\"; if (match($0, /\\(\\(\"[^\"]+\"/)) n = substr($0, RSTART + 3, RLENGTH - 4); f = \"\";',
    'if (n ~ /^(' + _SHELLS + ')$/) f = \"shell_socket\"; if (rp ~ /^(' + _MINER_PORTS + ')$/) f = f (f == \"\" ? \"\" : \",\") \"miner_port\";',
    'printf \"REC\\tconn\\tproto=tcp\\tlocal=%s\\tremote=%s\\trport=%s\\tproc=%s\\tflag=%s\\n\", l, ra, rp, n, f}}\' | head -n 300;',
    'else netstat -tulpn 2>/dev/null; netstat -tnp 2>/dev/null | grep ESTABLISHED | head -n 300; fi;',
    'echo "== interfaces in promiscuous mode";',
    "pr=$(ip -o link 2>/dev/null | grep PROMISC | awk -F': ' '{{print $2}}');",
    "if [ -n \"$pr\" ]; then for i in $pr; do echo \"WARN promiscuous: $i\"; printf 'REC\\tiface\\tname=%s\\tflag=promisc\\n' \"$i\"; done; else echo \"OK none\"; fi;",
    'echo "== /etc/hosts entries (besides localhost)";',
    "grep -vE '^[[:space:]]*(#|$)|[[:space:]](localhost|ip6-[a-z]+)([[:space:]]|$)' /etc/hosts 2>/dev/null;",
    'echo "== DNS servers"; grep -E "^nameserver" /etc/resolv.conf 2>/dev/null;',
    'echo "INFO resolv.conf changed $(stat -c %y /etc/resolv.conf 2>/dev/null | cut -c1-19), hosts changed $(stat -c %y /etc/hosts 2>/dev/null | cut -c1-19)"',
)

_IR_SESSIONS = _script(
    'echo "== logged in now"; who -a 2>/dev/null || who;',
    'echo "== activity"; w 2>/dev/null | head -n 40;',
    'echo "== SSH sessions, screen and tmux";',
    "ps -eo pid,user,etime,args 2>/dev/null | grep -E '[s]shd: [^ ]+@|[s]shd-session: |[t]mux|[S]CREEN|[s]creen ' | cut -c1-200;",
    'echo "== recent logins (last 30)"; last -n 30 -a 2>/dev/null | head -n 32 || echo "INFO last not available"',
)

_IR_USERS = _script(
    'd={days}; now=$(( $(date +%s) / 86400 ));',
    'echo "== accounts (records: login accounts and anything flagged; password hashes are never printed)";',
    "{{ getent shadow 2>/dev/null | awk -F: '{{print \"S:\" $1 \":\" ($2 == \"\" ? \"E\" : \"-\") \":\" $3}}'; getent passwd | sed 's/^/P:/'; getent group | sed 's/^/G:/'; }} |",
    "awk -F: -v now=\"$now\" -v d=\"$d\" '$1 == \"S\" {{lc[$2] = $4; if ($3 == \"E\") empty[$2] = 1; next}}",
    '$1 == \"G\" && $2 ~ /^(sudo|wheel|admin|docker|root|adm)$/ {{n = split($5, m, \",\"); for (i = 1; i <= n; i++) if (m[i] != \"\") grp[m[i]] = grp[m[i]] $2 \"+\"; next}}',
    '$1 == \"P\" {{u = $2; c++; order[c] = u; uid[u] = $4; home[u] = $7; sh[u] = $8}}',
    'END {{for (i = 1; i <= c; i++) {{u = order[i]; f = \"\"; login = sh[u] !~ /(nologin|false|sync|shutdown|halt)$/;',
    'if (uid[u] == 0 && u != \"root\") f = f \",uid0\"; if (empty[u]) f = f \",empty_password\";',
    'if (login && uid[u] > 0 && uid[u] < 1000 && u != \"sync\") f = f \",system_shell\"; if (grp[u] ~ /(^|[+])(sudo|wheel|admin|root)[+]/) f = f \",sudo_member\";',
    'age = (u in lc && lc[u] != \"\") ? now - lc[u] : \"?\"; if (age != \"?\" && age <= d && login) f = f \",recent\";',
    'if (login || f != \"\") printf \"REC\\tuser\\tname=%s\\tuid=%s\\tshell=%s\\thome=%s\\tpw_changed_days_ago=%s\\tgroups=%s\\tflag=%s\\n\", u, uid[u], sh[u], home[u], age, grp[u], substr(f, 2)}}}}\';',
    'echo "INFO /etc/passwd changed $(stat -c %y /etc/passwd 2>/dev/null | cut -c1-19), /etc/group changed $(stat -c %y /etc/group 2>/dev/null | cut -c1-19)";',
    'echo "== account changes in the logs (last $d days)"; h=$((d * 24));',
    _AUTH_LOG,
    "printf '%s\\n' \"$L\" | awk 'function after(w, i) {{for (i = 1; i < NF; i++) if ($i == w) return $(i + 1); return \"\"}} {{t = ($1 ~ /^[0-9][0-9][0-9][0-9]-/) ? $1 : $1 \" \" $2 \" \" $3; a = \"\"; u = \"\"}}",
    '/useradd(\\[[0-9]+\\])?: new user: / {{a = \"new_user\"; if (match($0, /name=[^,]+/)) u = substr($0, RSTART + 5, RLENGTH - 5)}}',
    '/usermod(\\[[0-9]+\\])?: add / {{u = after(\"add\"); g = $NF; gsub(/[^A-Za-z0-9_.-]/, \"\", u); gsub(/[^A-Za-z0-9_.-]/, \"\", g); a = \"add_to_group:\" g}}',
    '/(password changed for|chpasswd|passwd\\[[0-9]+\\]: .*changed)/ {{a = \"password_changed\"; u = $NF}}',
    '/(userdel|groupadd)(\\[[0-9]+\\])?: / {{a = ($0 ~ /userdel/) ? \"user_deleted\" : \"group_added\"; if (match($0, /name=[^,]+/)) u = substr($0, RSTART + 5, RLENGTH - 5); else {{u = $NF; gsub(/[^A-Za-z0-9_.-]/, \"\", u)}}}}',
    'a != \"\" {{printf \"REC\\tacct\\tts=%s\\taction=%s\\tuser=%s\\n\", t, a, u; n++}} END {{if (!n) print \"INFO no account changes found in the log\"}}\''
)

_IR_SSH_KEYS = _script(
    'd={days}; now=$(date +%s);',
    'echo "== AuthorizedKeysFile setting"; (sshd -T 2>/dev/null || /usr/sbin/sshd -T 2>/dev/null) | grep -i "^authorizedkeys" || echo "INFO sshd -T not available";',
    'echo "== authorized keys (fingerprints only, never the keys)"; n=0;',
    'for f in /root/.ssh/authorized_keys /root/.ssh/authorized_keys2 /home/*/.ssh/authorized_keys /home/*/.ssh/authorized_keys2; do',
    '[ -f "$f" ] || continue; o=$(stat -c %U "$f" 2>/dev/null); m=$(stat -c %Y "$f" 2>/dev/null); age=$(( (now - m) / 86400 ));',
    'echo "INFO $f owner $o changed $(date -d "@$m" "+%Y-%m-%d %H:%M" 2>/dev/null || echo "$age days ago") perms $(stat -c %a "$f" 2>/dev/null)";',
    "grep -vE '^[[:space:]]*(#|$)' \"$f\" | while IFS= read -r line; do n=$((n+1));",
    "fp=$(printf '%s\\n' \"$line\" | ssh-keygen -lf - 2>/dev/null | awk '{{print $2}}');",
    "info=$(printf '%s\\n' \"$line\" | awk '{{for (i = 1; i <= NF; i++) if ($i ~ /^(ssh-|ecdsa-|sk-)/) {{o = \"\"; for (j = 1; j < i; j++) o = o $j; c = \"\"; for (j = i + 2; j <= NF; j++) c = c (c == \"\" ? \"\" : \" \") $j; print $i \"\\t\" o \"\\t\" c; exit}}}}');",
    "t=$(printf '%s' \"$info\" | cut -f1); op=$(printf '%s' \"$info\" | cut -f2 | cut -c1-200); cm=$(printf '%s' \"$info\" | cut -f3 | cut -c1-100);",
    'fl=""; [ "$age" -le "$d" ] && fl="recent"; printf "%s" "$op" | grep -q "command=" && fl="${{fl:+$fl,}}key_command";',
    "printf 'REC\\tkey\\tuser=%s\\tfile=%s\\tfp=%s\\ttype=%s\\tcomment=%s\\toptions=%s\\tfile_age_days=%s\\tflag=%s\\n' \"$o\" \"$f\" \"${{fp:-unreadable}}\" \"$t\" \"$cm\" \"$op\" \"$age\" \"$fl\";",
    'done; done;',
    'echo "== other key files and folders with unsafe permissions";',
    'for s in /root/.ssh /home/*/.ssh; do [ -d "$s" ] || continue; p=$(stat -c %a "$s" 2>/dev/null);',
    'case "$p" in 700|500) ;; *) echo "WARN $s permissions $p";; esac; done'
)

_PERSIST_PLACES = ('/etc/systemd/system /run/systemd/system /etc/init.d /etc/rc.local /etc/rc.d /etc/crontab /etc/cron.d '
                   '/etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /var/spool/cron /var/spool/at '
                   '/etc/anacrontab /etc/profile /etc/profile.d /etc/bash.bashrc /etc/bashrc /etc/environment '
                   '/root/.bashrc /root/.profile /root/.bash_profile /etc/ld.so.preload /etc/ld.so.conf.d '
                   '/etc/udev/rules.d /etc/update-motd.d /etc/xdg/autostart /etc/sudoers /etc/sudoers.d /etc/pam.d '
                   '/etc/periodic /etc/local.d')
_SUSPICIOUS_CMD = ('/dev/tcp/|/dev/udp/|bash -i|sh -i|nc -e|ncat |socat |mkfifo|base64 -d|base64 --decode|'
                   'python[0-9.]* -c|perl -e|curl [^ ]*http[^|]*[|] *(ba)?sh|wget [^|]*[|] *(ba)?sh|chmod [+]?[0-7]*x /tmp|'
                   '/tmp/[.]|/dev/shm/')
_IR_PERSISTENCE = _script(
    'd={days}; now=$(date +%s);',
    'echo "== persistence places: one record per file; flags: recent (changed in the last $d days), tmp_target, suspicious command";',
    'find ' + _PERSIST_PLACES + ' -xdev \\( -type f -o -type l \\) 2>/dev/null | while IFS= read -r f; do',
    'm=$(stat -c %Y "$f" 2>/dev/null || echo 0); age=$(( (now - m) / 86400 )); fl=""; [ "$age" -le "$d" ] && fl="recent";',
    'x=""; if [ -f "$f" ]; then',
    "x=$(grep -hE '^[^#]*(" + _SUSPICIOUS_CMD + ")' \"$f\" 2>/dev/null | head -n 2 | tr '\\t' ' ' | cut -c1-200 | tr '\\n' ' ');",
    "grep -qE '^[[:space:]]*Exec[A-Za-z]*=.*(/tmp/|/dev/shm/|/var/tmp/|/[.])' \"$f\" 2>/dev/null && fl=\"${{fl:+$fl,}}tmp_target\"; fi;",
    '[ -n "$x" ] && fl="${{fl:+$fl,}}suspicious_command";',
    "printf 'REC\\tpersist\\tpath=%s\\tage_days=%s\\tlink=%s\\tdetail=%s\\tflag=%s\\n' \"$f\" \"$age\" \"$(readlink \"$f\" 2>/dev/null)\" \"$x\" \"$fl\";",
    "done | head -n 600;",
    'echo "== sudo rules without password (NOPASSWD)";',
    "grep -hE '^[^#]*NOPASSWD' /etc/sudoers /etc/sudoers.d/* 2>/dev/null || echo \"OK none\";",
    'echo "== at jobs"; atq 2>/dev/null || echo "INFO at not installed";',
    'echo "== systemd timers"; systemctl list-timers --all --no-pager 2>/dev/null | head -n 40 || echo "INFO systemd not available"'
)

_IR_KERNEL_MODULES = _script(
    'echo "== kernel taint: $(cat /proc/sys/kernel/tainted 2>/dev/null) (0 = clean; see kernel docs for bits)";',
    'kv=$(uname -r); echo "INFO kernel $kv";',
    'echo "== loaded modules (flags: tainted = out-of-tree/unsigned/proprietary, not_packaged = file outside the kernel tree)";',
    "awk '{{print $1}}' /proc/modules 2>/dev/null | while read -r m; do t=$(cat \"/sys/module/$m/taint\" 2>/dev/null); fl=\"\";",
    '[ -n "$t" ] && fl="tainted"; fn=$(modinfo -n "$m" 2>/dev/null);',
    'case "$fn" in "/lib/modules/$kv/kernel/"*|"/usr/lib/modules/$kv/kernel/"*|"") ;; *) fl="${{fl:+$fl,}}not_packaged";; esac;',
    "printf 'REC\\tmodule\\tname=%s\\ttaint=%s\\tfile=%s\\tflag=%s\\n' \"$m\" \"$t\" \"$fn\" \"$fl\"; done;",
    'echo "== modules live in /sys/module but missing from /proc/modules (hidden?)";',
    'h=0; for s in /sys/module/*/initstate; do m=${{s%/initstate}}; m=${{m##*/}};',
    "grep -q \"^$m \" /proc/modules 2>/dev/null || {{ echo \"WARN hidden module? $m\"; printf 'REC\\tmodule\\tname=%s\\tflag=hidden_module\\n' \"$m\"; h=1; }}; done;",
    '[ "$h" -eq 0 ] && echo "OK none"'
)

_WEB_ROOTS = '/var/www /srv /opt /usr/share/nginx /usr/share/httpd /var/lib/tomcat* /home/*/public_html'
_WEB_SHELL_RE = (r'eval *\( *(base64_decode|gzinflate|gzuncompress|str_rot13|\$_(POST|GET|REQUEST|COOKIE))|'
                 r'(system|shell_exec|passthru|exec|popen|proc_open|assert) *\( *\$_(GET|POST|REQUEST|COOKIE)|'
                 r'preg_replace *\(.*/e|Runtime\.getRuntime\(\)\.exec\(request|cmd\.exe|c99shell|r57shell|WSO ')
_IR_WEB_SHELLS = _script(
    'd={days};',
    'echo "== script files changed in the last $d days under web roots";',
    'find ' + _WEB_ROOTS + ' -xdev -type f \\( -name "*.php" -o -name "*.phtml" -o -name "*.php[3-8]" -o -name "*.jsp" -o -name "*.jspx"',
    '-o -name "*.asp" -o -name "*.aspx" -o -name "*.cgi" -o -name "*.pl" -o -name "*.py" -o -name "*.sh" \\) -mtime -"$d" 2>/dev/null | head -n 300 |',
    "while IFS= read -r f; do printf 'REC\\tchange\\tpath=%s\\tmtime=%s\\tflag=recent\\n' \"$f\" \"$(stat -c %y \"$f\" | cut -c1-19)\"; done;",
    'echo "== files with typical web-shell code";',
    "w=$(grep -rIlE '" + _WEB_SHELL_RE + "' --include='*.php' --include='*.phtml' --include='*.jsp' --include='*.jspx' --include='*.asp' --include='*.aspx' " + _WEB_ROOTS + " 2>/dev/null | head -n 100);",
    "if [ -n \"$w\" ]; then for f in $w; do echo \"FAIL possible web shell: $f\"; printf 'REC\\tfile\\tpath=%s\\tflag=web_shell\\n' \"$f\"; done; else echo \"OK no typical web-shell code found\"; fi"
)

_IR_PACKAGE_INTEGRITY = _script(
    'echo "== files changed since their package was installed (config files excluded)";',
    'n=0; if command -v dpkg >/dev/null 2>&1; then',
    "out=$(dpkg --verify 2>/dev/null | awk '$2 != \"c\" && $1 ~ /5/ {{print $NF}}');",
    "for p in $out; do k=$(dpkg -S \"$p\" 2>/dev/null | head -n 1 | cut -d: -f1); printf 'REC\\tmodified\\tpath=%s\\tpkg=%s\\tdetail=%s\\n' \"$p\" \"$k\" \"checksum differs (dpkg --verify)\"; n=$((n+1)); done;",
    'elif command -v rpm >/dev/null 2>&1; then',
    "out=$(rpm -Va --nomtime 2>/dev/null | awk '$2 != \"c\" && substr($1, 3, 1) == \"5\" {{print $NF}}');",
    "for p in $out; do k=$(rpm -qf \"$p\" 2>/dev/null | head -n 1); printf 'REC\\tmodified\\tpath=%s\\tpkg=%s\\tdetail=%s\\n' \"$p\" \"$k\" \"checksum differs (rpm -V)\"; n=$((n+1)); done;",
    'elif command -v apk >/dev/null 2>&1; then',
    "out=$(apk audit --system 2>/dev/null | awk '$1 == \"U\" {{print \"/\" $2}}');",
    "for p in $out; do printf 'REC\\tmodified\\tpath=%s\\tpkg=%s\\tdetail=%s\\n' \"$p\" \"$(apk info --who-owns \"$p\" 2>/dev/null | awk '{{print $NF}}')\" \"changed (apk audit)\"; n=$((n+1)); done;",
    'else echo "INFO no supported package manager (dpkg, rpm, apk)"; fi;',
    'if [ "$n" -eq 0 ]; then echo "OK no packaged system file differs from its package"; else echo "FAIL $n packaged files differ from their package"; fi'
)

_CRITICAL_BINARIES = ('sshd sudo su login passwd chsh ps ls netstat ss top w who last lsof find grep bash sh dash '
                      'cron crond systemd ip ifconfig curl wget nc python3 perl id stat readlink sha256sum '
                      'useradd usermod tar ssh scp busybox')
_IR_BINARY_HASHES = _script(
    'echo "== SHA-256 of critical programs and PAM modules, with their package (look the hashes up online, compare across hosts)";',
    '{{ for b in ' + _CRITICAL_BINARIES + '; do command -v "$b" 2>/dev/null; done;',
    "ls /usr/sbin/sshd /lib/*/security/pam_unix.so /lib/security/pam_unix.so /usr/lib/*/security/pam_unix.so /usr/lib64/security/pam_unix.so /lib64/security/pam_unix.so 2>/dev/null; }} 2>/dev/null |",
    'xargs -r readlink -f 2>/dev/null | sort -u | while IFS= read -r p; do [ -f "$p" ] || continue;',
    "s=$(sha256sum \"$p\" 2>/dev/null | awk '{{print $1}}'); k=\"\"; v=\"\";",
    'if command -v dpkg-query >/dev/null 2>&1; then k=$(dpkg -S "$p" 2>/dev/null | head -n 1 | cut -d: -f1);',
    '[ -z "$k" ] && k=$(dpkg -S "${{p#/usr}}" 2>/dev/null | head -n 1 | cut -d: -f1); [ -n "$k" ] && v=$(dpkg-query -W -f \'${{Version}}\' "${{k%%,*}}" 2>/dev/null);',
    "elif command -v rpm >/dev/null 2>&1; then k=$(rpm -qf --qf '%{{NAME}}' \"$p\" 2>/dev/null); v=$(rpm -qf --qf '%{{VERSION}}-%{{RELEASE}}' \"$p\" 2>/dev/null);",
    "elif command -v apk >/dev/null 2>&1; then kv=$(apk info --who-owns \"$p\" 2>/dev/null | awk '{{print $NF}}'); k=${{kv%-*-*}}; v=${{kv#\"$k\"-}}; fi;",
    "printf 'REC\\thash\\tpath=%s\\tsha256=%s\\tpkg=%s\\tver=%s\\n' \"$p\" \"$s\" \"${{k:-not packaged}}\" \"$v\"; done"
)

_IR_RECENT_CHANGES = _script(
    'h={hours}; m=$((h * 60));',
    'echo "== system files changed in the last $h hours (programs, libraries, /etc, /usr/local, /opt, spools)";',
    'find /etc /bin /sbin /usr/bin /usr/sbin /usr/lib /lib /lib64 /usr/local /opt /var/spool /boot -xdev -type f -mmin -"$m" 2>/dev/null | head -n 400 |',
    "while IFS= read -r f; do printf 'REC\\tchange\\tpath=%s\\tmtime=%s\\n' \"$f\" \"$(stat -c %y \"$f\" | cut -c1-19)\"; done;",
    'echo "== SUID/SGID files (one record each)";',
    "find / -xdev -type f \\( -perm -4000 -o -perm -2000 \\) 2>/dev/null | head -n 300 | while IFS= read -r f; do fl=\"\";",
    '[ -n "$(find "$f" -mmin -"$m" 2>/dev/null)" ] && fl="recent"; printf \'REC\\tsuid\\tpath=%s\\tflag=%s\\n\' "$f" "$fl"; done;',
    'echo "== files with capabilities";',
    "if command -v getcap >/dev/null 2>&1; then getcap -r / 2>/dev/null | head -n 100 | awk '{{p = $1; $1 = \"\"; sub(/^ /, \"\"); printf \"REC\\tcap\\tpath=%s\\tcaps=%s\\n\", p, $0}}'; else echo \"INFO getcap not installed\"; fi"
)

_HISTORY_RE = ('wget |curl |/dev/tcp|nc |ncat |socat |base64 |chmod [+0-7]*x|python[0-9.]* -c|perl -e|useradd|'
               'usermod|passwd |authorized_keys|crontab|iptables|nft |ufw |history -c|unset HISTFILE|rm -rf /var/log|'
               'shred|> */var/log|auditctl|systemctl (stop|disable)|setenforce|insmod|modprobe')
_IR_LOG_TAMPERING = _script(
    'echo "== login records and auth logs (empty or missing logs are a sign of wiping)";',
    'for f in /var/log/wtmp /var/log/btmp /var/log/lastlog /var/log/auth.log /var/log/secure /var/log/messages /var/log/syslog /var/log/audit/audit.log; do',
    'if [ -e "$f" ]; then s=$(stat -c %s "$f" 2>/dev/null); echo "INFO $f size $s changed $(stat -c %y "$f" 2>/dev/null | cut -c1-19)";',
    "case \"$f\" in */btmp|*/lastlog) ;; *) [ \"$s\" = 0 ] && {{ echo \"WARN $f is empty\"; printf 'REC\\tlog\\tpath=%s\\tflag=log_wiped\\n' \"$f\"; }};; esac; fi; done;",
    "if pgrep -x rsyslogd >/dev/null 2>&1 && [ ! -e /var/log/auth.log ] && [ ! -e /var/log/secure ]; then echo \"WARN rsyslog runs but there is no auth.log or secure\"; printf 'REC\\tlog\\tpath=auth.log\\tflag=log_missing\\n'; fi;",
    'echo "== journal";',
    'if command -v journalctl >/dev/null 2>&1; then v=$(journalctl --verify -q 2>&1 | grep -iE "fail|corrupt" | head -n 5);',
    "if [ -n \"$v\" ]; then echo \"FAIL journal verification:\"; echo \"$v\"; printf 'REC\\tlog\\tpath=journal\\tflag=journal_corrupt\\n'; else echo \"OK journal verifies (or has no sealing)\"; fi;",
    'journalctl --list-boots --no-pager 2>/dev/null | tail -n 5; else echo "INFO no journal"; fi;',
    'echo "== shell history files (symlinked to /dev/null or emptied, and suspicious commands)";',
    'for f in /root/.bash_history /root/.ash_history /root/.zsh_history /home/*/.bash_history /home/*/.zsh_history /home/*/.ash_history; do',
    '[ -e "$f" ] || [ -L "$f" ] || continue; t=$(readlink "$f" 2>/dev/null);',
    "if [ \"$t\" = /dev/null ] || [ ! -s \"$f\" ]; then echo \"WARN $f is ${{t:+a link to $t}}${{t:-empty}}\"; printf 'REC\\thistory\\tpath=%s\\tflag=history_null\\n' \"$f\"; continue; fi;",
    "x=$(grep -nE '" + _HISTORY_RE + "' \"$f\" 2>/dev/null | tail -n 15 | cut -c1-200); [ -n \"$x\" ] && {{ echo \"-- suspicious commands in $f (latest 15)\"; echo \"$x\"; }}; done;",
    'echo "== history disabled in shell startup files";',
    "grep -HnE 'HISTFILE=/dev/null|unset HISTFILE|HISTSIZE=0|set \\+o history' /etc/profile /etc/profile.d/* /etc/bash.bashrc /etc/bashrc /root/.bashrc /root/.profile /home/*/.bashrc /home/*/.profile 2>/dev/null",
    "| while IFS= read -r l; do echo \"WARN $l\"; printf 'REC\\tconfig\\tline=%s\\tflag=history_null\\n' \"$l\"; done; true"
)

_IR_AUDIT_TAMPERING = _script(
    'd={days};',
    'echo "== auditd now";',
    'if command -v auditctl >/dev/null 2>&1; then s=$(auditctl -s 2>&1); echo "$s" | head -n 8;',
    "echo \"$s\" | grep -qE '^enabled 0' && {{ echo \"FAIL auditing is disabled\"; printf 'REC\\taudit\\tstate=disabled\\tflag=audit_disabled\\n'; }};",
    'r=$(auditctl -l 2>/dev/null | grep -vc "^No rules"); echo "INFO rules loaded: $r";',
    "[ \"$r\" -eq 0 ] && {{ echo \"FAIL no audit rules loaded\"; printf 'REC\\taudit\\tstate=no_rules\\tflag=audit_disabled\\n'; }};",
    'else echo "WARN auditd not installed"; fi;',
    'systemctl show auditd -p ActiveState -p ActiveEnterTimestamp -p InactiveEnterTimestamp 2>/dev/null;',
    'echo "== audit configuration changes and daemon stops (last 7 days, ausearch)";',
    # --input-logs: without a terminal ausearch reads its standard input and finds nothing.
    # Changes with no login behind them (auid unset) are the rules loaded at boot or by a service: counted, not listed.
    "if command -v ausearch >/dev/null 2>&1; then e=$(ausearch --input-logs -i -m CONFIG_CHANGE,DAEMON_END,DAEMON_ABORT -ts week-ago 2>/dev/null | grep -E '^type=(CONFIG_CHANGE|DAEMON_END|DAEMON_ABORT)');",
    "b=$(printf '%s\\n' \"$e\" | grep -c '^type=CONFIG_CHANGE.* auid=unset '); [ \"$b\" -gt 0 ] && echo \"INFO $b changes by the system itself (rules loaded at boot or by a service)\";",
    "printf '%s\\n' \"$e\" | grep -v '^type=CONFIG_CHANGE.* auid=unset ' | grep . | tail -n 30 | cut -c1-250 |",
    "while IFS= read -r l; do echo \"WARN $l\"; printf 'REC\\taudit\\tevent=%s\\tflag=audit_config_change\\n' \"$(printf '%s' \"$l\" | cut -c1-200)\"; done; else echo \"INFO ausearch not available\"; fi;",
    'echo "== commands stopping or changing auditing in the logs (last $d days)";',
    _ALL_LOGS,
    "printf '%s\\n' \"$G\" | grep -E 'auditctl +-(D|e *0)|systemctl (stop|disable|mask) auditd|service auditd stop|auditd.*(exiting|stopped|terminated)|audit: .*(audit_enabled=0|backlog limit exceeded)' | tail -n 30 | cut -c1-250 |",
    "while IFS= read -r l; do echo \"WARN $l\"; printf 'REC\\taudit\\tevent=%s\\tflag=audit_stopped\\n' \"$(printf '%s' \"$l\" | cut -c1-200)\"; done;",
    'echo "== audit rule files"; ls -l --time-style=+%Y-%m-%d_%H:%M /etc/audit/audit.rules /etc/audit/rules.d/ 2>/dev/null || echo "INFO none"'
)

_IR_FIREWALL_TAMPERING = _script(
    'd={days};',
    'echo "== current rules";',
    "if command -v iptables-save >/dev/null 2>&1; then iptables-save 2>/dev/null | awk '/^\\*/ {{t = $1}} /^:/ && t == \"*filter\" {{print \"INFO chain\", substr($1, 2), \"policy\", $2}}",
    '/^-A INPUT -j ACCEPT$/ {{print \"WARN INPUT accepts everything:\", $0; printf \"REC\\tfirewall\\trule=%s\\tflag=firewall_open\\n\", $0}} /^-A/ {{n++}} END {{print \"INFO iptables rules:\", n + 0}}\';',
    'else echo "INFO iptables-save not available"; fi;',
    'echo "== firewall services"; for s in firewalld ufw nftables netfilter-persistent iptables; do',
    'st=$(systemctl show "$s" -p ActiveState -p ActiveEnterTimestamp -p InactiveEnterTimestamp 2>/dev/null | tr "\\n" " "); [ -n "$st" ] && echo "INFO $s $st"; done;',
    'echo "== firewall configuration files changed in the last $d days";',
    "find /etc/iptables /etc/sysconfig/iptables /etc/sysconfig/ip6tables /etc/nftables.conf /etc/nftables.d /etc/ufw /etc/firewalld -xdev -type f -mtime -\"$d\" 2>/dev/null |",
    "while IFS= read -r f; do echo \"WARN changed: $f\"; printf 'REC\\tfirewall\\tpath=%s\\tflag=firewall_change\\n' \"$f\"; done;",
    'echo "== firewall commands in the logs (last $d days)";',
    _ALL_LOGS,
    "printf '%s\\n' \"$G\" | grep -E 'COMMAND=.*(iptables|ip6tables|nft|ufw|firewall-cmd)|ufw.*(disable|allow|delete)|firewalld.*(stopped|Stopped|reload)|nftables.*(Stopped|flush)' | tail -n 40 | cut -c1-250 |",
    "while IFS= read -r l; do echo \"WARN $l\"; printf 'REC\\tfirewall\\tevent=%s\\tflag=firewall_change\\n' \"$(printf '%s' \"$l\" | cut -c1-200)\"; done; true"
)

_IR_AUTH_EVENTS = _script(
    'h={hours};',
    'echo "== SSH, sudo and su events: accepted logins (latest 400), failed logins summed per source, sudo commands (latest 100)";',
    _AUTH_LOG,
    'echo "INFO source: ${{src:-none}}";',
    "printf '%s\\n' \"$L\" | awk 'function ts() {{return ($1 ~ /^[0-9][0-9][0-9][0-9]-/) ? $1 : $1 \" \" $2 \" \" $3}}",
    'function after(w, i) {{for (i = 1; i < NF; i++) if ($i == w) return $(i + 1); return \"\"}}',
    '/sshd(-session)?\\[[0-9]+\\]: Accepted / {{u = after(\"for\"); s = after(\"from\"); m = \"\"; if (match($0, /Accepted [a-z\\/-]+/)) m = substr($0, RSTART + 9, RLENGTH - 9);',
    'k = \"\"; if (match($0, /SHA256:[A-Za-z0-9+\\/]+/)) k = substr($0, RSTART, RLENGTH);',
    'acc[++na] = sprintf(\"REC\\tlogin\\tts=%s\\tuser=%s\\tsrc=%s\\tresult=accepted\\tmethod=%s\\tkey=%s\", ts(), u, s, m, k); next}}',
    '/sshd(-session)?\\[[0-9]+\\]: (Failed [a-z-]+ for|Invalid user )/ {{s = after(\"from\"); u = after(\"for\"); if (u == \"invalid\" || u == \"\") u = after(\"user\");',
    'if (!(s in fc)) {{ff[s] = ts(); fu[s] = \"\"}} fc[s]++; fl[s] = ts(); if (index(fu[s], u \",\") == 0 && length(fu[s]) < 150) fu[s] = fu[s] u \",\"; nf++; next}}',
    '/sudo(\\[[0-9]+\\])?: .*COMMAND=/ {{u = \"\"; for (i = 1; i < NF; i++) if ($i ~ /^sudo(\\[[0-9]+\\])?:$/) {{u = $(i + 1); break}}',
    't = \"\"; if (match($0, /USER=[^ ;]+/)) t = substr($0, RSTART + 5, RLENGTH - 5); c = \"\"; if (match($0, /COMMAND=.*/)) c = substr($0, RSTART + 8, 150);',
    'sd[++ns] = sprintf(\"REC\\tsudo\\tts=%s\\tuser=%s\\tas=%s\\tcmd=%s\", ts(), u, t, c); next}}',
    '/(su|su-l)(\\[[0-9]+\\])?: .*session opened for user / {{su[++nu] = sprintf(\"REC\\tsu\\tts=%s\\tline=%s\", ts(), substr($0, index($0, \"session opened\"), 120)); next}}',
    'END {{for (i = (na > 400 ? na - 399 : 1); i <= na; i++) print acc[i];',
    'for (s in fc) printf \"REC\\tfailsum\\tsrc=%s\\tcount=%d\\tfirst=%s\\tlast=%s\\tusers=%s\\n\", s, fc[s], ff[s], fl[s], fu[s];',
    'for (i = (ns > 100 ? ns - 99 : 1); i <= ns; i++) print sd[i]; for (i = (nu > 50 ? nu - 49 : 1); i <= nu; i++) print su[i];',
    'printf \"INFO accepted logins: %d, failed: %d, sudo: %d, su: %d\\n\", na, nf, ns, nu}}\''
)

_IR_CONTAINERS = _script(
    'if ! command -v docker >/dev/null 2>&1; then echo "INFO docker not installed"; exit 0; fi;',
    'echo "== containers (privileged, host mounts, start time)";',
    'ids=$(docker ps -aq 2>/dev/null); [ -z "$ids" ] && {{ echo "INFO no containers"; exit 0; }};',
    "docker inspect --format '{{{{.Name}}}}\\t{{{{.Config.Image}}}}\\t{{{{.HostConfig.Privileged}}}}\\t{{{{.State.StartedAt}}}}\\t{{{{.HostConfig.NetworkMode}}}}\\t{{{{.HostConfig.PidMode}}}}\\t{{{{range .Mounts}}}}{{{{.Source}}}}:{{{{.Destination}}}} {{{{end}}}}' $ids 2>/dev/null |",
    "awk -F'\\t' '{{f = \"\"; if ($3 == \"true\") f = \"privileged_container\"; if ($7 ~ /(^| )\\/:|docker\\.sock/) f = f (f == \"\" ? \"\" : \",\") \"socket_mount\";",
    'if ($5 == \"host\" || $6 == \"host\") f = f (f == \"\" ? \"\" : \",\") \"host_namespace\";',
    'printf \"REC\\tcontainer\\tname=%s\\timage=%s\\tprivileged=%s\\tstarted=%s\\tnet=%s\\tpid=%s\\tmounts=%s\\tflag=%s\\n\", substr($1, 2), $2, $3, $4, $5, $6, substr($7, 1, 300), f}}\';',
    "echo \"== images\"; docker images --format '{{{{.Repository}}}}:{{{{.Tag}}}} {{{{.ID}}}} created {{{{.CreatedSince}}}}' 2>/dev/null | head -n 50"
)

_IR_TRIAGE = _script(
    'o=$(',
    'n=0; for p in /proc/[0-9]*; do e=$(readlink "$p/exe" 2>/dev/null) || continue; a=$(tr "\\000" " " < "$p/cmdline" 2>/dev/null | cut -c1-80);',
    "if [ \"${{e% (deleted)}}\" != \"$e\" ] || printf '%s' \"$e\" | grep -qE '^(/tmp|/dev/shm|/var/tmp)/|/\\.[^/]' || printf '%s' \"$a\" | grep -q '^\\['; then echo \"FAIL process: pid ${{p#/proc/}} $e $a\"; n=1; fi; done;",
    '[ "$n" -eq 0 ] && echo "OK process: no deleted, tmp-folder or fake kernel-thread programs";',
    '[ -s /etc/ld.so.preload ] && echo "FAIL preload: /etc/ld.so.preload is not empty" || echo "OK preload: none";',
    "getent passwd | awk -F: '$3 == 0 && $1 != \"root\" {{print \"FAIL users: UID 0 account\", $1; x = 1}} END {{if (!x) print \"OK users: only root has UID 0\"}}';",
    "ss -Htnp state established 2>/dev/null | grep -E '\\(\\(\"(sh|bash|dash|zsh|python[0-9.]*|perl|nc|ncat|socat|php)\"' | head -n 5 | sed 's/^/FAIL network: shell or interpreter with a connection: /';",
    "ss -Htulpn 2>/dev/null | grep -E '\\(\\(\"(sh|bash|dash|zsh|python[0-9.]*|perl|nc|ncat|socat|php)\"' | head -n 5 | sed 's/^/FAIL network: shell or interpreter listening: /';",
    "k=$(find /root/.ssh /home/*/.ssh -name 'authorized_keys*' -mtime -7 2>/dev/null); [ -n \"$k\" ] && echo \"WARN ssh: authorized_keys changed in 7 days: $(echo $k)\" || echo \"OK ssh: no authorized_keys changed in 7 days\";",
    "c=$(find /etc/systemd/system /etc/cron.d /etc/crontab /var/spool/cron /etc/profile.d /etc/rc.local /etc/init.d /etc/update-motd.d -xdev -type f -mtime -7 2>/dev/null | head -n 10);",
    '[ -n "$c" ] && echo "WARN persistence: changed in 7 days: $(echo $c)" || echo "OK persistence: nothing changed in 7 days";',
    'if command -v auditctl >/dev/null 2>&1; then auditctl -s 2>/dev/null | grep -q "^enabled 0" && echo "FAIL audit: disabled" || echo "OK audit: enabled"; else echo "WARN audit: auditd not installed"; fi;',
    'for f in /var/log/wtmp /var/log/auth.log /var/log/secure; do [ -e "$f" ] && [ ! -s "$f" ] && echo "WARN logs: $f is empty"; done;',
    "for f in /root/.bash_history /home/*/.bash_history; do [ \"$(readlink \"$f\" 2>/dev/null)\" = /dev/null ] && echo \"FAIL history: $f links to /dev/null\"; done;",
    "ip -o link 2>/dev/null | grep -q PROMISC && echo 'WARN network: interface in promiscuous mode';",
    'true);',
    "printf '%s\\n' \"$o\";",
    "echo \"== summary: $(printf '%s\\n' \"$o\" | grep -c '^FAIL') FAIL, $(printf '%s\\n' \"$o\" | grep -c '^WARN') WARN, $(printf '%s\\n' \"$o\" | grep -c '^OK') OK\""
)

_DAYS = {'name': 'days', 'type': 'int', 'min': 1, 'max': 365, 'default': 30,
         'description': 'How many days back count as recent'}
_HOURS = {'name': 'hours', 'type': 'int', 'min': 1, 'max': 2160, 'default': 72,
          'description': 'How many hours back to look'}
_KEY_PATHS = ['/root/.ssh/', '/home/*/.ssh/']

IR_ACTIONS = [
    dict(name='ir_triage', title='Break-in triage (one call)', category=_CATEGORY, use_sudo=True,
         timeout_seconds=90, command_template=_IR_TRIAGE, policy_exempt_paths=_KEY_PATHS + ['/root/.bash_history'],
         description='Quick check for the strongest signs of a break-in: programs running from deleted files, '
                     'temporary folders or disguised as kernel threads; ld.so.preload; extra UID 0 accounts; '
                     'shells or interpreters with network connections; authorized_keys and persistence files '
                     'changed in 7 days; auditing disabled; emptied logs; history linked to /dev/null; '
                     'promiscuous interfaces. Ends with a count of FAIL/WARN/OK. Start here.'
                     ' Read-only; runs as root; changes nothing.'),
    dict(name='ir_processes', title='Suspicious processes', category=_CATEGORY, use_sudo=True,
         timeout_seconds=90, command_template=_IR_PROCESSES,
         description='Every running program (one record per program) with flags: deleted_exe (binary deleted '
                     'after start), tmp_exe (runs from /tmp, /dev/shm, /var/tmp or a hidden folder), fake_kthread '
                     '(user program named like a [kernel thread]), ld_preload_env, hidden_proc (in /proc but not '
                     'in ps). Also /etc/ld.so.preload and the top CPU users (miners).' + _NOTE),
    dict(name='ir_network', title='Network: listeners and connections', category=_CATEGORY, use_sudo=True,
         command_template=_IR_NETWORK,
         description='Listening ports with their program, established connections with remote address and '
                     'program, flags for shells or interpreters with sockets (reverse/bind shells) and connections '
                     'to common mining or backdoor ports, promiscuous interfaces, /etc/hosts entries and DNS '
                     'servers.' + _NOTE),
    dict(name='ir_sessions', title='Current sessions', category=_CATEGORY, use_sudo=True,
         command_template=_IR_SESSIONS,
         description='Who is logged in now (who, w), SSH sessions, screen/tmux sessions and the last 30 logins.'
                     ' Read-only; runs as root; changes nothing.'),
    dict(name='ir_users', title='Users and account changes', category=_CATEGORY, use_sudo=True,
         command_template=_IR_USERS, parameters=[_DAYS],
         description='Login accounts and flagged accounts (uid0, empty_password, system_shell for system '
                     'accounts given a shell, recent password change), membership of sudo/wheel/admin/docker, '
                     'and account changes found in the logs (new users, users added to groups, password changes, '
                     'deleted users). Password hashes are never printed.' + _NOTE),
    dict(name='ir_ssh_keys', title='SSH authorized keys', category=_CATEGORY, use_sudo=True,
         command_template=_IR_SSH_KEYS, parameters=[_DAYS], policy_exempt_paths=_KEY_PATHS,
         description='Every authorized_keys file of root and the users: owner, change date, and per key the '
                     'fingerprint, type, comment and options (command= forced commands are flagged); keys in '
                     'files changed in the last N days are flagged recent. Never prints the keys themselves. '
                     'Reads /root/.ssh/ and /home/*/.ssh/ through an explicit policy exemption.' + _NOTE),
    dict(name='ir_persistence', title='Persistence (services, cron, startup files)', category=_CATEGORY,
         use_sudo=True, timeout_seconds=120, command_template=_IR_PERSISTENCE, parameters=[_DAYS],
         policy_exempt_paths=['/root/.bashrc', '/root/.profile', '/root/.bash_profile', '/etc/sudoers',
                              '/etc/sudoers.d/'],
         description='One record per file in the places attackers use to survive a reboot: systemd units, '
                     'init scripts, rc.local, cron and at, shell startup files, ld.so.preload, udev rules, MOTD '
                     'scripts, sudoers, PAM. Flags: recent (changed in the last N days), tmp_target (a unit runs '
                     'something from /tmp, /dev/shm or a hidden folder), suspicious_command (reverse shells, '
                     'download-and-run, base64). Also sudo NOPASSWD rules, at jobs and timers.' + _NOTE),
    dict(name='ir_kernel_modules', title='Kernel modules', category=_CATEGORY, use_sudo=True,
         command_template=_IR_KERNEL_MODULES,
         description='Kernel taint, loaded modules with flags tainted (out-of-tree, unsigned, proprietary) and '
                     'not_packaged (file outside the kernel tree), and modules live in /sys/module but missing '
                     'from /proc/modules (hidden by a rootkit?).' + _NOTE),
    dict(name='ir_web_shells', title='Web shells', category=_CATEGORY, use_sudo=True, timeout_seconds=300,
         command_template=_IR_WEB_SHELLS, parameters=[_DAYS],
         description='Script files (php, jsp, asp, cgi, pl, py, sh) changed in the last N days under web roots '
                     '(/var/www, /srv, /opt, nginx, httpd, tomcat, public_html), and files containing typical '
                     'web-shell code (eval of base64, system($_GET), ...).' + _NOTE),
    dict(name='ir_package_integrity', title='Package integrity (modified binaries)', category=_CATEGORY,
         use_sudo=True, timeout_seconds=900, command_template=_IR_PACKAGE_INTEGRITY,
         description='Files whose checksum differs from the installed package (dpkg --verify, rpm -V, '
                     'apk audit), configuration files excluded: a replaced sshd, ps or PAM module shows up here. '
                     'Offline check against the package database. Can take several minutes.' + _NOTE),
    dict(name='ir_binary_hashes', title='Hashes of critical programs', category=_CATEGORY, use_sudo=True,
         timeout_seconds=120, command_template=_IR_BINARY_HASHES,
         description='SHA-256 of critical programs (sshd, sudo, su, login, ps, ls, ss, netstat, bash, cron, '
                     'systemd, curl, ...) and pam_unix.so, with package name and version. analyze_batches flags '
                     'hosts whose hash differs from hosts with the same package version, and lists the distinct '
                     'hashes so the agent can check them against known-good sources online.' + _NOTE),
    dict(name='ir_recent_changes', title='Recently changed system files', category=_CATEGORY, use_sudo=True,
         timeout_seconds=300, command_template=_IR_RECENT_CHANGES, parameters=[_HOURS], policy_exempt_paths=['/boot/'],
         description='Timeline of files changed in the last N hours in /etc, program and library folders, '
                     '/usr/local, /opt, spools and /boot; every SUID/SGID file (recent ones flagged); files with '
                     'capabilities.' + _NOTE),
    dict(name='ir_log_tampering', title='Log and history tampering', category=_CATEGORY, use_sudo=True,
         command_template=_IR_LOG_TAMPERING,
         policy_exempt_paths=['/root/.bash_history', '/root/.ash_history', '/root/.zsh_history', '/root/.bashrc',
                              '/root/.profile'],
         description='Empty or missing wtmp, btmp, lastlog and auth logs, journal verification and boots, shell '
                     'history files linked to /dev/null or emptied, suspicious commands in history files (the '
                     'matching lines only; output is masked), and history disabled in startup files.' + _NOTE),
    dict(name='ir_audit_tampering', title='Audit tampering', category=_CATEGORY, use_sudo=True,
         command_template=_IR_AUDIT_TAMPERING, parameters=[_DAYS],
         description='Whether auditing is disabled or has no rules, auditd start/stop times, CONFIG_CHANGE and '
                     'DAEMON_END events (ausearch, last 7 days), commands in the logs that stopped auditd or '
                     'deleted rules, and when the rule files changed.' + _NOTE),
    dict(name='ir_firewall_tampering', title='Firewall tampering', category=_CATEGORY, use_sudo=True,
         command_template=_IR_FIREWALL_TAMPERING, parameters=[_DAYS],
         description='Current filter policies and rule count (an INPUT rule accepting everything is flagged), '
                     'when firewall services started or stopped, firewall configuration files changed in the '
                     'last N days, and firewall commands found in the logs.' + _NOTE),
    dict(name='ir_auth_events', title='Logins, sudo and su (for correlation)', category=_CATEGORY,
         use_sudo=True, timeout_seconds=120, command_template=_IR_AUTH_EVENTS, parameters=[_HOURS],
         description='Accepted SSH logins (user, source, method, key fingerprint; latest 400), failed logins '
                     'summed per source address, sudo commands (latest 100) and su sessions, from the journal or '
                     'auth.log/secure. Run it on a group and use analyze_batches to find the same user or source '
                     'on many hosts in a short time, and brute forces that succeeded.' + _NOTE),
    dict(name='ir_containers', title='Containers (privileged, host mounts)', category=_CATEGORY, use_sudo=True,
         command_template=_IR_CONTAINERS,
         description='Docker containers with image, start time, privileged mode, host network/PID namespace and '
                     'mounts (/ or the Docker socket are flagged), and images present.' + _NOTE),
]
