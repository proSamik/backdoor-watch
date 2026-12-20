#!/bin/bash
# backdoor-watch macOS scanner. Read-only. Prints one finding per line:
#   SEVERITY|key|message      SEVERITY = EXTERNAL | LAN | LOCAL
#   CTX|section|text          context lines, not findings
export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"
f() { printf '%s|%s|%s\n' "$1" "$2" "$3"; }
c() { printf 'CTX|%s|%s\n' "$1" "$2"; }
WINDOW_H="${BW_WINDOW_HOURS:-6}"

is_private() { case "$1" in 10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|127.*|169.254.*|fe80*|::1|fd*|fc*|100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*|22[4-9].*|23[0-9].*|"*"|"") return 0;; esac; return 1; }
signer() {
  local p="$1"; [ -e "$p" ] || { echo "missing"; return; }
  local out; out=$(codesign -dv --verbose=2 "$p" 2>&1)
  echo "$out" | grep -q "not signed" && { echo "unsigned"; return; }
  echo "$out" | grep -q "Signature=adhoc" && { echo "adhoc"; return; }
  echo "$out" | grep -q "Authority=Software Signing" && { echo "Apple"; return; }
  local t; t=$(echo "$out" | sed -n 's/^Authority=Developer ID Application: //p' | head -1)
  [ -n "$t" ] && { echo "DevID:$t"; return; }
  echo "$out" | grep -q "Apple Mac OS Application Signing" && { echo "AppStore"; return; }
  echo "other"
}
DEVDIRS="$HOME/.cache/*|$HOME/.local/*|$HOME/.docker/*|$HOME/.bun/*|$HOME/.nvm/*|$HOME/.cargo/*|$HOME/.rustup/*|$HOME/.pyenv/*|$HOME/.lima/*|$HOME/.orbstack/*|$HOME/.npm/*|$HOME/.vscode/*|$HOME/.cursor/*|$HOME/Library/Caches/*/org.sparkle-project.Sparkle/*"
suspicious_path() { local p="$1"; eval "case \"\$p\" in $DEVDIRS) return 1;; esac"
  case "$p" in /tmp/*|/private/tmp/*|/var/tmp/*|/Users/Shared/*|*/.*/*|/Library/Caches/*|"$HOME"/Library/Caches/*|"$HOME"/Downloads/*) return 0;; esac; return 1; }
_ext_from_lsof() { awk 'NR>1{print $9}' | grep -- '->' | sed 's/.*->//; s/:[0-9]*$//; s/^\[//; s/\]$//' | while read -r h; do is_private "$h" || echo "$h"; done | sort -u | head -8 | tr '\n' ' '; }
ext_conns_of_pid()  { lsof -nP -a -p "$1" -i 2>/dev/null | _ext_from_lsof; }
ext_conns_of_name() { lsof -nP -a -c "$1" -i 2>/dev/null | _ext_from_lsof; }

NET=$(netstat -anv -p tcp 2>/dev/null)
if echo "$NET" | grep -q '^tcp'; then
  LISTEN=$(echo "$NET" | awk '$6=="LISTEN"{print $4, $11}')
  ESTAB=$(echo "$NET" | awk '$6=="ESTABLISHED"{print $4, $5, $11}')
else
  # netstat can come back empty when the parent app lacks Local Network access; use lsof instead
  # (lsof without root sees only this user's sockets).
  c note "netstat returned no sockets (Local Network privacy?); using lsof, which shows only this user's processes"
  dot() { local a="$1"; a="${a#[}"; a="${a/]:/:}"; echo "${a%:*}.${a##*:}"; }
  lsof_rows() { lsof -nP -iTCP -sTCP:"$1" -Fpcn 2>/dev/null | awk '/^p/{p=substr($0,2)} /^c/{c=substr($0,2); gsub(/ /,"_",c)} /^n/{print c, p, substr($0,2)}'; }
  LISTEN=$(lsof_rows LISTEN | while read -r n pid a; do echo "$(dot "$a") $n:$pid"; done | sort -u)
  ESTAB=$(lsof_rows ESTABLISHED | while read -r n pid a; do echo "$(dot "${a%%->*}") $(dot "${a##*->}") $n:$pid"; done | sort -u)
fi
lport() { echo "${1##*.}"; }; lhost() { echo "${1%.*}"; }

# Does this Mac hold a public IP directly (no NAT)? Then LAN-listening ports are internet-facing.
PUBLIC_IF=""
for ip in $(ifconfig | awk '/inet /{print $2}'); do is_private "$ip" || PUBLIC_IF="$ip"; done

# ================================================================ EXTERNAL
LPORTS=$(echo "$LISTEN" | awk '{print $1}' | sed 's/.*\.//' | sort -u)
echo "$ESTAB" | while read -r loc rem proc; do
  lp=$(lport "$loc"); rh=$(lhost "$rem")
  echo "$LPORTS" | grep -qx "$lp" || continue
  is_private "$rh" && continue
  f EXTERNAL "inbound:${proc%%:*}:$lp" "Inbound connection FROM internet $rh to this machine's port $lp (${proc%%:*})"
done

RAT='TeamViewer|AnyDesk|RustDesk|Splashtop|LogMeIn|ScreenConnect|ConnectWise|GoToMyPC|RemotePC|remoting_host|ngrok|cloudflared|tailscaled|zerotier-one|frpc|chisel|bore |localtonet|playit|Parsec.app|NoMachine|nxserver|x11vnc|meterpreter'
ps -axo pid=,comm= | while read -r pid exe; do
  case "$exe" in /System/*) continue;; esac
  bin=$(basename -- "$exe"); echo "$bin " | grep -qE "^($RAT)" || continue
  cmd=$(ps -o command= -p "$pid" 2>/dev/null); ext=$(ext_conns_of_pid "$pid")
  f EXTERNAL "tool:$bin" "Remote-access/tunnel tool running: $bin (pid $pid), outside peers: ${ext:-not visible (QUIC/UDP or idle)}. Cmd: $(echo "$cmd" | cut -c1-120)"
done
ps -axo pid=,command= | grep -E "ssh .*-R ?[0-9]|ssh .* -[a-zA-Z]*R |autossh|nc -l|ncat -l|socat .*(exec|EXEC)|/dev/tcp/" | grep -v grep | while read -r pid cmd; do
  f EXTERNAL "revtunnel:$(echo "$cmd" | tr -s ' ' | cut -c1-60)" "Reverse tunnel / bind shell (lets a remote host reach in): pid $pid $(echo "$cmd" | cut -c1-160)"
done
for app in /Applications/*.app "$HOME"/Applications/*.app; do
  n=$(basename "$app" .app); echo "$n" | grep -qE "$RAT" && f LAN "app:$n" "Remote-access app installed (not running): $app"
done

# camera / mic / screen recording, from the macOS privacy-indicator log
SENS=$(/usr/bin/log show --last "${WINDOW_H}h" --style compact --predicate 'subsystem == "com.apple.controlcenter" AND category == "sensor-indicators" AND eventMessage CONTAINS "attributions changed"' 2>/dev/null)
echo "$SENS" | grep -oE '"(mic|cam|scr):[^"]*"' | tr -d '"' | sort | uniq -c | while read -r n item; do
  kind="${item%%:*}"; bid="${item#*:}"
  case "$kind" in cam) w="CAMERA";; mic) w="MICROPHONE";; scr) w="SCREEN RECORDING";; esac
  pid=$(lsappinfo info -only pid -app "$bid" 2>/dev/null | grep -oE 'pid"? ?= ?[0-9]+' | grep -oE '[0-9]+' | head -1)
  name=""; [ -n "$pid" ] && name=$(basename "$(ps -o comm= -p "$pid" 2>/dev/null)"); name="${name:-$bid}"
  ext=""; [ "$name" != "$bid" ] && ext=$(ext_conns_of_name "$name"); [ -z "$ext" ] && [ -n "$pid" ] && ext=$(ext_conns_of_pid "$pid")
  if [ -n "$ext" ]; then f EXTERNAL "sensor:$kind:$bid" "$w used by $name ($n times in ${WINDOW_H}h) while it is connected to the internet: $ext"
  else f LOCAL "sensor:$kind:$bid" "$w used by $name ($n times in ${WINDOW_H}h), no internet connection seen from it now"; fi
done
for it in $(echo "$SENS" | tail -1 | grep -oE '"(mic|cam):[^"]*"' | tr -d '"'); do
  f EXTERNAL "live:$it" "LIVE NOW: ${it%%:*} is on, used by ${it#*:}"
done
TCCU="$HOME/Library/Application Support/com.apple.TCC/TCC.db"
if sqlite3 "$TCCU" "select 1" >/dev/null 2>&1; then
  sqlite3 "$TCCU" "select replace(service,'kTCCService',''), client from access where auth_value=2 and service in ('kTCCServiceMicrophone','kTCCServiceCamera')" | tr '|' ' ' | while read -r svc cl; do
    f LOCAL "perm:$svc:$cl" "$svc permission granted to $cl"; done
else c note "Camera/mic permission list not readable (needs Full Disk Access for the scanning process)"; fi

profiles status -type enrollment 2>/dev/null | grep -qi "MDM enrollment: Yes" && f EXTERNAL "mdm" "Machine is MDM-enrolled: a remote server can push apps and settings"
P=$(profiles list 2>&1); echo "$P" | grep -qiE "no configuration profiles" || echo "$P" | grep -i "attribute: name" | while read -r l; do f EXTERNAL "profile:$l" "Configuration profile installed: $l"; done
PX=$(scutil --proxy)
if echo "$PX" | grep -qE "(HTTP|HTTPS|SOCKS)Enable : 1|ProxyAutoConfigEnable : 1"; then
  ph=$(echo "$PX" | sed -n 's/.*Proxy : //p;s/.*ProxyAutoConfigURLString : //p' | head -1)
  f EXTERNAL "proxy:$ph" "System traffic goes through a proxy: $ph"
fi

# ================================================================ LAN (or EXTERNAL when this host has a public IP)
echo "$LISTEN" | while read -r addr proc; do
  h=$(lhost "$addr"); p=$(lport "$addr")
  case "$h" in 127.*|::1|fe80*) continue;; esac
  pid="${proc##*:}"; exe=$(ps -o comm= -p "$pid" 2>/dev/null); n=$(basename -- "${exe:-${proc%%:*}}")
  case "$p" in 22) d=" [SSH remote login]";; 5900) d=" [Screen Sharing/VNC]";; 3283) d=" [Apple Remote Desktop]";; 445) d=" [SMB file sharing]";; 548) d=" [AFP file sharing]";; 3031) d=" [Remote Apple Events]";; *) d="";; esac
  s=$( [ -e "$exe" ] && signer "$exe" || echo "?")
  if [ -n "$PUBLIC_IF" ]; then f EXTERNAL "listen:$n:$p" "Port $p is open on a PUBLIC IP ($PUBLIC_IF): $n ($s)$d"
  else f LAN "listen:$n:$p" "Accepts connections on port $p from the LAN: $n ($s)$d"; fi
done
[ -f "$HOME/.ssh/authorized_keys" ] && grep -vE '^\s*(#|$)' "$HOME/.ssh/authorized_keys" | awk '{print $NF}' | while read -r k; do f LAN "sshkey:$k" "SSH key can log in as you: $k"; done

# ================================================================ LOCAL
csrutil status 2>/dev/null | grep -q enabled || f LOCAL "sip-off" "System Integrity Protection is disabled"
spctl --status 2>/dev/null | grep -q enabled || f LOCAL "gatekeeper-off" "Gatekeeper is disabled"
fdesetup status 2>/dev/null | grep -q "On" || f LOCAL "filevault-off" "FileVault disk encryption is off"
/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>/dev/null | grep -qiE "enabled|State = [12]" || f LOCAL "firewall-off" "macOS application firewall is off"
for d in "$HOME/Library/LaunchAgents" /Library/LaunchAgents /Library/LaunchDaemons; do
  for pl in "$d"/*.plist; do [ -e "$pl" ] || continue
    prog=$(/usr/libexec/PlistBuddy -c "Print :Program" "$pl" 2>/dev/null); [ -z "$prog" ] && prog=$(/usr/libexec/PlistBuddy -c "Print :ProgramArguments:0" "$pl" 2>/dev/null)
    s=$(signer "$prog"); b=$(basename "$pl")
    if grep -qE "curl|wget|base64|/dev/tcp|python -c|osascript -e" "$pl" 2>/dev/null; then f LOCAL "launch:$pl" "Startup item contains a download/encoded command: $pl"
    elif suspicious_path "$prog" && [ "${s%%:*}" != "DevID" ]; then f LOCAL "launch:$pl" "Startup item runs from a temp/hidden path: $b -> $prog ($s)"
    else f LOCAL "launch:$pl" "Startup item: $b -> ${prog:-?} ($s)"; fi
  done
done
[ -d /Library/StartupItems ] && ls /Library/StartupItems | while read -r s; do f LOCAL "startupitem:$s" "Legacy StartupItem: /Library/StartupItems/$s"; done
crontab -l 2>/dev/null | grep -vE '^#|^$|backdoor-watch' | while IFS= read -r l; do f LOCAL "cron:$(echo "$l" | cksum | cut -d' ' -f1)" "Cron job: $(echo "$l" | cut -c1-140)"; done
defaults read com.apple.loginwindow LoginHook >/dev/null 2>&1 && f LOCAL "loginhook" "Login hook is set"
ls /etc/sudoers.d 2>/dev/null | while read -r l; do f LOCAL "sudoers:$l" "sudoers.d file: $l"; done
grep -vE '^\s*#|^\s*$|localhost|broadcasthost' /etc/hosts | while read -r l; do f LOCAL "hosts:$l" "/etc/hosts entry: $l"; done
for rc in .zshrc .zprofile .zshenv .bash_profile .bashrc .profile; do
  [ -f "$HOME/$rc" ] && grep -nE "curl .*\| *(ba|z)?sh|wget .*\| *sh|base64 (-d|--decode)|/dev/tcp/|nc -e" "$HOME/$rc" | while read -r l; do f LOCAL "rc:$rc:$l" "$rc runs a downloaded/encoded command: $l"; done
done
kextstat 2>/dev/null | awk 'NR>1{print $6}' | grep -v com.apple | while read -r k; do f LOCAL "kext:$k" "Third-party kernel extension loaded: $k"; done
systemextensionsctl list 2>/dev/null | grep activated | awk '{print $4}' | while read -r k; do f LOCAL "sysext:$k" "System extension active: $k"; done
ls /Library/Audio/Plug-Ins/HAL 2>/dev/null | while read -r k; do f LOCAL "hal:$k" "Audio driver that can capture system audio: $k"; done
ps -axo comm= | sort -u | while read -r exe; do
  case "$exe" in /System/*|/usr/libexec/*|/usr/sbin/*|/usr/bin/*|/sbin/*|/bin/*) continue;; esac
  [ -e "$exe" ] || continue; s=$(signer "$exe")
  if suspicious_path "$exe" && [ "${s%%:*}" != "DevID" ] && [ "$s" != "Apple" ]; then f LOCAL "proc:$exe" "Process running from a temp/hidden path: $exe ($s)"
  elif [ "$s" = "unsigned" ]; then f LOCAL "proc:$exe" "Unsigned process running: $exe"; fi
done
for d in $(scutil --dns | awk '/nameserver\[[0-9]\]/{print $3}' | sort -u); do f LOCAL "dns:$d" "DNS server in use: $d"; done

# outbound context
echo "$ESTAB" | while read -r l r p; do h=$(lhost "$r"); is_private "$h" || echo "${p%%:*} $h"; done | sort | uniq -c | sort -rn | head -20 | while read -r n p h; do c outbound "$p -> $h x$n"; done

# ================================================================ LAN devices (only on private networks)
IFACE=$(route -n get default 2>/dev/null | awk '/interface:/{print $2}'); MYIP=$(ipconfig getifaddr "$IFACE" 2>/dev/null)
GW=$(route -n get default 2>/dev/null | awk '/gateway:/{print $2}')
if [ "${BW_NO_LAN:-0}" != 1 ] && [ -n "$MYIP" ] && is_private "$MYIP" && [ -z "$PUBLIC_IF" ]; then
  command -v nmap >/dev/null && nmap -sn -T4 "${MYIP%.*}.0/24" >/dev/null 2>&1 || for i in $(seq 1 254); do ping -c1 -t1 "${MYIP%.*}.$i" >/dev/null 2>&1 & done; wait
  DEV=$(arp -an -i "$IFACE" | awk '/at [0-9a-f]/{gsub(/[()]/,"",$2); print $2, $4}' | grep -v "ff:ff:ff:ff:ff:ff" | grep -vE "^(22[4-9]|23[0-9])\." | sort -t. -k4 -n)
  echo "$DEV" | while read -r ip mac; do [ -n "$ip" ] || continue
    hn=$(host "$ip" "$GW" 2>/dev/null | awk '/pointer/{print $NF}' | sed 's/\.$//')
    f LAN "device:$mac" "Device on your network: $ip $mac $hn"
  done
  RISKY="21 23 135 139 445 1080 2323 3306 3389 4444 5555 5900 5901 6379 7547 8291 9200 27017 31337"
  for ip in $(echo "$DEV" | awk '{print $1}'); do (
    for p in $RISKY; do nc -z -G 1 -w 1 "$ip" "$p" >/dev/null 2>&1 || continue
      case "$p" in
        7547) [ "$ip" = "$GW" ] && f EXTERNAL "tr069:$ip" "Router $ip runs TR-069 (port 7547): the ISP can remotely manage the router" || f LAN "port:$ip:$p" "$ip has TR-069 port 7547 open";;
        4444|31337|2323) f EXTERNAL "backdoor:$ip:$p" "$ip has a classic backdoor port open: $p";;
        5555) f LAN "port:$ip:5555" "$ip: Android ADB debugging open on 5555 (full device control for any authorized computer)";;
        23) f LAN "port:$ip:23" "$ip: Telnet open on 23 (unencrypted remote shell)";;
        3389) f LAN "port:$ip:3389" "$ip: Remote Desktop (RDP) open on 3389";;
        5900|5901) f LAN "port:$ip:$p" "$ip: VNC screen sharing open on $p";;
        *) f LAN "port:$ip:$p" "$ip has port $p open";;
      esac
    done ) &
  done; wait
else c note "LAN scan skipped (public IP, no network, or BW_NO_LAN=1)"; fi
exit 0
