#!/bin/bash
# backdoor-watch Linux scanner. Read-only. Works as a normal user; sees more as root.
#   SEVERITY|key|message      SEVERITY = EXTERNAL | LAN | LOCAL
#   CTX|section|text
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"
f() { printf '%s|%s|%s\n' "$1" "$2" "$3"; }
c() { printf 'CTX|%s|%s\n' "$1" "$2"; }
WINDOW_H="${BW_WINDOW_HOURS:-6}"
ROOT=0; [ "$(id -u)" = 0 ] && ROOT=1
[ $ROOT = 1 ] || c note "Running as $(id -un): other users' processes, firewall rules and root's files are not visible. Run with sudo for a full scan."

is_private() { case "$1" in 10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|127.*|169.254.*|fe80*|::1|::ffff:127.*|fd*|fc*|100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*|22[4-9].*|23[0-9].*|"*"|0.0.0.0|::|"[::]"|"") return 0;; esac; return 1; }
strip_port() { local a="$1"; a="${a%:*}"; a="${a#[}"; a="${a%]}"; a="${a#::ffff:}"; echo "$a"; }
proc_name() { [ -r "/proc/$1/comm" ] && cat "/proc/$1/comm" 2>/dev/null || echo "?"; }
ext_conns_of_pid() { ss -Htnp state established 2>/dev/null | grep "pid=$1," | awk '{print $4}' | while read -r r; do h=$(strip_port "$r"); is_private "$h" || echo "$h"; done | sort -u | head -8 | tr '\n' ' '; }

PUBLIC_IP=""
for ip in $(ip -4 -o addr show 2>/dev/null | awk '{print $4}' | cut -d/ -f1) $(ip -6 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1); do
  is_private "$ip" || { PUBLIC_IP="$ip"; break; }
done
[ -n "$PUBLIC_IP" ] && c note "This host has a public IP ($PUBLIC_IP): every port open on all interfaces is reachable from the internet unless a firewall blocks it."

# ================================================================ listening ports
LISTEN=$(ss -Htulnp 2>/dev/null)
LPORTS=$(echo "$LISTEN" | awk '{print $5}' | sed 's/.*://' | sort -u)
FW="unknown"
if [ $ROOT = 1 ]; then
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then FW="ufw"
  elif nft list ruleset 2>/dev/null | grep -qE "policy drop|drop"; then FW="nftables"
  elif iptables -S INPUT 2>/dev/null | grep -qE "^-P INPUT DROP|-j DROP|-j REJECT"; then FW="iptables"
  else FW="none"; f LOCAL "firewall-off" "No active host firewall found (ufw/nftables/iptables)"; fi
fi
echo "$LISTEN" | while read -r proto state rq sq local peer procinfo; do
  h=$(strip_port "$local"); p="${local##*:}"
  case "$h" in 127.*|::1|localhost|*%lo) continue;; esac
  pid=$(echo "$procinfo" | grep -oE 'pid=[0-9]+' | head -1 | cut -d= -f2)
  n=$(echo "$procinfo" | grep -oE '"[^"]+"' | head -1 | tr -d '"'); n="${n:-?}"
  case "$p" in 22) d=" [SSH]";; 23) d=" [Telnet]";; 3389) d=" [RDP]";; 5900|5901) d=" [VNC]";; 445|139) d=" [SMB]";; 2375) d=" [Docker API, unauthenticated root access]";; 6379) d=" [Redis]";; 27017) d=" [MongoDB]";; 3306) d=" [MySQL]";; 5432) d=" [PostgreSQL]";; *) d="";; esac
  if [ -n "$PUBLIC_IP" ] && { [ "$h" = "0.0.0.0" ] || [ "$h" = "*" ] || [ "$h" = "::" ] || [ "$h" = "$PUBLIC_IP" ]; }; then
    f EXTERNAL "listen:$proto:$n:$p" "Port $p/$proto open on all interfaces of a PUBLIC host: $n$d (firewall: $FW)"
  else f LAN "listen:$proto:$n:$p" "Port $p/$proto accepts connections from the network: $n$d"; fi
done
# docker publishes ports past ufw
if command -v docker >/dev/null && docker ps >/dev/null 2>&1; then
  docker ps --format '{{.Names}}|{{.Ports}}' | while IFS='|' read -r name ports; do
    echo "$ports" | tr ',' '\n' | grep -oE '(0\.0\.0\.0|\[?::\]?):[0-9]+' | sed 's/.*://' | sort -u | while read -r hp; do
      [ -n "$PUBLIC_IP" ] && f EXTERNAL "docker:$name:$hp" "Docker container $name publishes port $hp on all interfaces (Docker bypasses ufw)" \
                          || f LAN "docker:$name:$hp" "Docker container $name publishes port $hp to the network"
    done
  done
fi

# ================================================================ inbound connections from internet
ss -Htnp state established 2>/dev/null | while read -r rq sq local peer procinfo; do
  lp="${local##*:}"; rh=$(strip_port "$peer")
  echo "$LPORTS" | grep -qx "$lp" || continue
  is_private "$rh" && continue
  n=$(echo "$procinfo" | grep -oE '"[^"]+"' | head -1 | tr -d '"')
  f EXTERNAL "inbound:${n:-?}:$lp" "Inbound connection FROM internet $rh to port $lp (${n:-unknown process})"
done | sort -u -t'|' -k2,2

# SSH daemon hardening when it is reachable
if echo "$LPORTS" | grep -qx 22 || pgrep -x sshd >/dev/null; then
  CFG=$( (sshd -T 2>/dev/null) || cat /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null)
  SEV=LAN; [ -n "$PUBLIC_IP" ] && SEV=EXTERNAL
  echo "$CFG" | grep -iqE "^\s*passwordauthentication\s+yes" && f $SEV "ssh-password" "SSH allows password logins (brute-forceable)"
  echo "$CFG" | grep -iqE "^\s*permitrootlogin\s+yes" && f $SEV "ssh-root" "SSH allows direct root login with a password"
  echo "$CFG" | grep -iqE "^\s*permitemptypasswords\s+yes" && f $SEV "ssh-empty" "SSH permits empty passwords"
fi

# ================================================================ tunnels / remote control
RAT='TeamViewer|teamviewerd|anydesk|rustdesk|splashtop|logmein|ScreenConnect|connectwise|remoting_host|chrome-remote-desktop|ngrok|cloudflared|tailscaled|zerotier-one|frpc|chisel|bore |localtonet|playit|nxserver|x11vnc|vncserver|Xvnc|meterpreter|gsocket|gs-netcat'
ps -eo pid=,comm= | while read -r pid bin; do
  echo "$bin " | grep -qiE "^($RAT)" || continue
  cmd=$(ps -o args= -p "$pid" 2>/dev/null); ext=$(ext_conns_of_pid "$pid")
  f EXTERNAL "tool:$bin" "Remote-access/tunnel tool running: $bin (pid $pid), outside peers: ${ext:-not visible (UDP or idle)}. Cmd: $(echo "$cmd" | cut -c1-120)"
done
ps -eo pid=,args= | grep -E "ssh .*-R ?[0-9]|ssh .* -[a-zA-Z]*R |autossh|nc .*-l|ncat .*-l|socat .*(exec|EXEC|SYSTEM)|bash -i|/dev/tcp/|python.*pty.spawn" | grep -v grep | while read -r pid cmd; do
  f EXTERNAL "revtunnel:$(echo "$cmd" | tr -s ' ' | cut -c1-60)" "Reverse tunnel / shell (lets a remote host reach in): pid $pid $(echo "$cmd" | cut -c1-160)"
done

# ================================================================ camera / microphone
for dev in /dev/video* /dev/snd/pcmC*c; do
  [ -e "$dev" ] || continue
  pids=$( (fuser "$dev" 2>/dev/null) | tr -s ' ' '\n' | grep -oE '[0-9]+' )
  for pid in $pids; do
    n=$(proc_name "$pid"); ext=$(ext_conns_of_pid "$pid")
    case "$dev" in /dev/video*) w="CAMERA";; *) w="MICROPHONE";; esac
    [ -n "$ext" ] && f EXTERNAL "sensor:$w:$n" "$w ($dev) open NOW by $n (pid $pid) while connected to the internet: $ext" \
                  || f LOCAL "sensor:$w:$n" "$w ($dev) open NOW by $n (pid $pid)"
  done
done
if command -v pactl >/dev/null; then
  pactl list source-outputs 2>/dev/null | grep -E 'application.name|application.process.id' | paste - - 2>/dev/null | while read -r l; do
    n=$(echo "$l" | sed -n 's/.*application.name = "\([^"]*\)".*/\1/p'); pid=$(echo "$l" | sed -n 's/.*process.id = "\([0-9]*\)".*/\1/p')
    ext=""; [ -n "$pid" ] && ext=$(ext_conns_of_pid "$pid")
    [ -n "$ext" ] && f EXTERNAL "sensor:MIC:$n" "MICROPHONE being recorded NOW by $n while connected to the internet: $ext" || f LOCAL "sensor:MIC:$n" "MICROPHONE being recorded NOW by $n"
  done
fi
ps -eo pid=,args= | grep -E "x11grab|gdigrab|kmsgrab|xwd -root|import -window root|scrot|grim |wf-recorder|obs " | grep -v grep | while read -r pid cmd; do
  f LOCAL "screen:$(basename "$(echo "$cmd" | awk '{print $1}')")" "Screen capture process running: pid $pid $(echo "$cmd" | cut -c1-120)"
done

# ================================================================ persistence / rootkit signs
[ -s /etc/ld.so.preload ] && f LOCAL "ld-preload" "/etc/ld.so.preload is set (classic rootkit technique): $(tr '\n' ' ' < /etc/ld.so.preload)"
awk -F: '$3==0 && $1!="root"{print $1}' /etc/passwd | while read -r u; do f LOCAL "uid0:$u" "Extra account with root UID 0: $u"; done
for d in /tmp /var/tmp /dev/shm; do
  find "$d" -maxdepth 3 -type f -perm -u+x 2>/dev/null | head -20 | while read -r x; do f LOCAL "tmpexec:$x" "Executable file in $d: $x"; done
done
for pdir in /proc/[0-9]*; do
  exe=$(readlink "$pdir/exe" 2>/dev/null) || continue
  pid="${pdir#/proc/}"
  case "$exe" in
    *" (deleted)") case "$exe" in /usr/*|/opt/*|/snap/*|/memfd:*) ;; *) f LOCAL "deleted:${exe% (deleted)}" "Process $pid runs a binary that was deleted from disk (common malware trick): $exe";; esac;;
    /tmp/*|/var/tmp/*|/dev/shm/*) f LOCAL "proc:$exe" "Process $pid runs from a temp directory: $exe";;
    /memfd:*) f LOCAL "memfd:$(proc_name "$pid")" "Process $pid ($(proc_name "$pid")) runs from memory only (fileless): $exe";;
  esac
done
for dir in /etc/systemd/system "$HOME/.config/systemd/user"; do
  find "$dir" -maxdepth 2 -name '*.service' -type f 2>/dev/null | while read -r u; do
    ex=$(grep -m1 -E '^ExecStart=' "$u" | cut -d= -f2- | cut -c1-120)
    if echo "$ex" | grep -qE "curl|wget|base64|/dev/tcp|/tmp/|/dev/shm|nc "; then f LOCAL "unit:$u" "Service runs a download/temp/encoded command: $(basename "$u") -> $ex"
    else f LOCAL "unit:$u" "Custom service: $(basename "$u") -> $ex"; fi
  done
done
crontab -l 2>/dev/null | grep -vE '^#|^$|backdoor-watch' | while IFS= read -r l; do f LOCAL "cron:$(echo "$l" | cksum | cut -d' ' -f1)" "Cron job: $(echo "$l" | cut -c1-140)"; done
cat /etc/crontab /etc/cron.d/* 2>/dev/null | grep -vE '^\s*#|^\s*$|^[A-Z_]+=|run-parts|backdoor-watch' | while IFS= read -r l; do
  f LOCAL "syscron:$(echo "$l" | cksum | cut -d' ' -f1)" "System cron job: $(echo "$l" | cut -c1-140)"; done
[ -x /etc/rc.local ] && grep -vE '^\s*#|^\s*$|exit 0' /etc/rc.local | while read -r l; do f LOCAL "rclocal:$l" "/etc/rc.local runs: $l"; done
KEYFILES="$HOME/.ssh/authorized_keys"; [ $ROOT = 1 ] && KEYFILES="$KEYFILES /root/.ssh/authorized_keys $(ls /home/*/.ssh/authorized_keys 2>/dev/null)"
for kf in $KEYFILES; do [ -f "$kf" ] || continue
  SEV=LAN; [ -n "$PUBLIC_IP" ] && SEV=EXTERNAL
  grep -vE '^\s*(#|$)' "$kf" | awk '{print $NF}' | sort -u | while read -r k; do f $SEV "sshkey:$kf:$k" "SSH key can log in ($kf): $k"; done
done
ls /etc/sudoers.d 2>/dev/null | grep -v README | while read -r l; do f LOCAL "sudoers:$l" "sudoers.d file: $l"; done
grep -hE "NOPASSWD" /etc/sudoers /etc/sudoers.d/* 2>/dev/null | grep -v '^\s*#' | while read -r l; do f LOCAL "nopasswd:$l" "Passwordless sudo rule: $l"; done
for rc in .bashrc .bash_profile .profile .zshrc .zprofile; do
  [ -f "$HOME/$rc" ] && grep -nE "curl .*\| *(ba|z)?sh|wget .*\| *sh|base64 (-d|--decode)|/dev/tcp/|nc -e" "$HOME/$rc" | while read -r l; do f LOCAL "rc:$rc:$l" "$rc runs a downloaded/encoded command: $l"; done
done
grep -vE '^\s*#|^\s*$|localhost|ip6-|ff0|fe00|127\.0\.1\.1' /etc/hosts 2>/dev/null | while read -r l; do f LOCAL "hosts:$l" "/etc/hosts entry: $l"; done
for d in $(grep -E '^nameserver' /etc/resolv.conf 2>/dev/null | awk '{print $2}'); do f LOCAL "dns:$d" "DNS server in use: $d"; done
[ -n "${http_proxy}${https_proxy}${HTTP_PROXY}${HTTPS_PROXY}" ] && f EXTERNAL "proxy" "Proxy set in environment: ${https_proxy:-${http_proxy:-${HTTPS_PROXY:-$HTTP_PROXY}}}"
t=$(cat /proc/sys/kernel/tainted 2>/dev/null); [ -n "$t" ] && [ "$t" != 0 ] && c note "Kernel is tainted ($t): out-of-tree or unsigned modules are loaded"

# outbound context
ss -Htnp state established 2>/dev/null | while read -r rq sq local peer procinfo; do
  h=$(strip_port "$peer"); is_private "$h" && continue
  n=$(echo "$procinfo" | grep -oE '"[^"]+"' | head -1 | tr -d '"'); echo "${n:-?} $h"
done | sort | uniq -c | sort -rn | head -20 | while read -r n p h; do c outbound "$p -> $h x$n"; done

# ================================================================ LAN devices (only on private networks)
GW=$(ip route show default 2>/dev/null | awk '{print $3; exit}')
IFACE=$(ip route show default 2>/dev/null | awk '{print $5; exit}')
MYIP=$(ip -4 -o addr show "$IFACE" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -1)
if [ "${BW_NO_LAN:-0}" != 1 ] && [ -n "$MYIP" ] && is_private "$MYIP" && [ -z "$PUBLIC_IP" ] && [ "${MYIP%%.*}" != 172 ]; then
  NET="${MYIP%.*}"
  if command -v nmap >/dev/null; then nmap -sn -T4 "$NET.0/24" >/dev/null 2>&1
  else for i in $(seq 1 254); do (ping -c1 -W1 "$NET.$i" >/dev/null 2>&1 &); done; sleep 3; fi
  DEV=$(ip neigh show dev "$IFACE" 2>/dev/null | awk '/lladdr/ && $1 ~ /^[0-9.]+$/ {print $1, $3}' | sort -t. -k4 -n)
  echo "$DEV" | while read -r ip mac; do [ -n "$ip" ] && f LAN "device:$mac" "Device on your network: $ip $mac"; done
  RISKY="21 23 135 139 445 1080 2323 3306 3389 4444 5555 5900 5901 6379 7547 8291 9200 27017 31337"
  for ip in $(echo "$DEV" | awk '{print $1}'); do (
    for p in $RISKY; do timeout 1 bash -c "</dev/tcp/$ip/$p" 2>/dev/null || continue
      case "$p" in
        7547) [ "$ip" = "$GW" ] && f EXTERNAL "tr069:$ip" "Router $ip runs TR-069 (port 7547): the ISP can remotely manage the router" || f LAN "port:$ip:$p" "$ip has TR-069 port 7547 open";;
        4444|31337|2323) f EXTERNAL "backdoor:$ip:$p" "$ip has a classic backdoor port open: $p";;
        5555) f LAN "port:$ip:5555" "$ip: Android ADB debugging open on 5555";;
        23) f LAN "port:$ip:23" "$ip: Telnet open on 23 (unencrypted remote shell)";;
        3389) f LAN "port:$ip:3389" "$ip: Remote Desktop (RDP) open on 3389";;
        5900|5901) f LAN "port:$ip:$p" "$ip: VNC screen sharing open on $p";;
        *) f LAN "port:$ip:$p" "$ip has port $p open";;
      esac
    done ) &
  done; wait
else c note "LAN scan skipped (public IP, container network, no network, or BW_NO_LAN=1)"; fi
exit 0
