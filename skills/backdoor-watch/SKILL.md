---
name: backdoor-watch
description: Scan this computer (macOS, Linux or Windows) for anything that could give a remote attacker access to files, devices, camera, microphone or screen - open ports, remote-access tools, tunnels, reverse shells, backdoor persistence, rogue devices on the local network - and set up an automatic scan every 6 hours that notifies on new findings. Use when the user asks to check for hackers, backdoors, trojans, RATs, malware, remote access, spying, "is someone in my computer", or wants periodic security monitoring.
---

# backdoor-watch

Read-only security audit. It never changes, fixes or deletes anything. It reports findings and sends notifications.

Run it with `npx -y backdoor-watch <command>`, or `backdoor-watch <command>` if it is installed globally.

## Severity: who can get in

| Severity | Meaning | Examples |
|---|---|---|
| **EXTERNAL** | Something outside the user's network has, or had, a path in | inbound connection from an internet IP; tunnel (cloudflared, ngrok, tailscale, reverse SSH); remote-control app (TeamViewer, AnyDesk ...); port open on a public IP; Docker port on a public server; camera, mic or screen used by an app that is talking to the internet; MDM or proxy; router TR-069 |
| **LAN** | Reachable only from devices on the same network | ports listening on all interfaces behind NAT; SSH keys; SMB shares; RDP; Android ADB on a phone; new device joining the Wi-Fi |
| **LOCAL** | On this machine only | startup items, cron, services, scheduled tasks, unsigned or temp-folder processes, deleted-binary processes, LD_PRELOAD, Defender exclusions, firewall off |

Each finding has a stable key. A finding the user has not acknowledged is marked ★ (new) and triggers a notification.

## Before the first scan: prerequisites

Check `node -v`. backdoor-watch needs Node.js 16 or newer and nothing else. If Node is missing, tell the user and, with their OK, install it:
- macOS: `brew install node`, or the LTS .pkg from nodejs.org if Homebrew is missing (Homebrew itself comes from https://brew.sh)
- Debian/Ubuntu: `sudo apt install -y nodejs npm`
- Fedora: `sudo dnf install nodejs`
- Arch: `sudo pacman -S nodejs npm`
- Windows: `winget install OpenJS.NodeJS.LTS`, then a new terminal

`nmap` is optional on macOS and Linux; it makes the LAN sweep faster and more complete. If Node truly cannot be installed, run the scanner directly: `bash scanners/macos.sh`, `bash scanners/linux.sh` or `powershell -ExecutionPolicy Bypass -File scanners\windows.ps1` from the package or repo. That prints `SEVERITY|key|message` lines, without reports, acknowledgements or notifications.

## Workflow

1. **Scan**: `npx -y backdoor-watch scan --json` and parse the JSON. The fields are `counts`, `findings[] {severity, key, message, new}` and `context[]` (notes plus current outbound connections). A full macOS scan takes about 1 minute (LAN sweep included); Linux and Windows take a few seconds. Use `--no-lan` to skip the network sweep.
2. **Explain, EXTERNAL first.** For each finding, say in plain words who could get in and through what. Recognise the user's own tools: a tunnel they set up, their dev server, their SSH key. Ask before calling one of these benign. Never present a finding as malware unless there is a concrete sign of it: a temp-folder binary, a deleted binary, a download-and-run command, a backdoor port, or an unknown remote-access tool.
3. **Do not fix anything unless the user asks.** If they ask, show the exact command first. Back up before removing anything, and prefer the uninstaller the vendor documents.
4. **Acknowledge** the findings the user confirms are theirs, so they stop alerting:
   - `npx -y backdoor-watch accept <key-or-prefix> ...` for specific findings, e.g. `accept tool:cloudflared sensor:scr:`
   - `npx -y backdoor-watch accept` for all findings in the last scan, but only when the user says everything is expected.
5. **Schedule**: `npx -y backdoor-watch schedule --every 6`. This copies the tool to `~/.backdoor-watch/app` and adds a cron entry (macOS/Linux) or a Task Scheduler task (Windows). Options:
   - `--webhook <url>`: Slack, Discord or ntfy alerts, useful on headless servers.
   - `--notify external`: alert only on EXTERNAL findings.

   Check it with `status`. Remove it with `unschedule`.

## Notes per OS

- **macOS**: camera, mic and screen use comes from the Control Center privacy-indicator log. The list of camera/mic permission grants is readable only if the scanning process has Full Disk Access; for scheduled scans that means `/usr/sbin/cron` plus a reboot.
- **Linux**: run with `sudo` for a full view: other users' processes, firewall state, root's SSH keys. A server with a public IP turns every port on all interfaces into an EXTERNAL finding. Docker-published ports bypass ufw.
- **Windows**: camera and mic history comes from the CapabilityAccessManager usage log. Run as Administrator to also see Defender exclusions.
- The LAN device sweep runs only on private networks (192.168.x, 10.x), never from a server with a public IP.

## Checking reachability from the internet

A scan from inside the network cannot prove what the internet can reach. If the user has a machine outside their network, such as a VPS, offer to probe their public IP from it, for example `timeout 4 bash -c "</dev/tcp/<public-ip>/<port>"`, and report which ports answer. Only probe IPs the user owns.

## Files

`~/.backdoor-watch/`:
- `latest.txt`: the latest report
- `reports/`: about 30 days of reports
- `last.json`: the last scan's results
- `accepted.txt`: acknowledged finding keys
- `config.json`: settings
- `scan.log`: one line per scan

Exit code of `scan`: 2 = new EXTERNAL findings, 1 = other new findings, 0 = nothing new.
