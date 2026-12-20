<p align="center"><img src="https://raw.githubusercontent.com/proSamik/backdoor-watch/main/docs/images/banner.jpg" alt="backdoor-watch: a cute owl with a magnifying glass inspecting a home network of router, phone and laptop. Who can get into your computer? Scans every 6 hours on macOS, Linux and Windows."></p>

<p align="center">
  <a href="https://github.com/proSamik/backdoor-watch/stargazers"><img src="https://img.shields.io/github/stars/proSamik/backdoor-watch?style=social&label=Star%20this%20repo" alt="Star this repo on GitHub"></a>
  &nbsp;
  <a href="https://www.npmjs.com/package/backdoor-watch"><img src="https://img.shields.io/npm/v/backdoor-watch?color=2ea44f&label=npm" alt="npm version"></a>
  &nbsp;
  <a href="https://www.npmjs.com/package/backdoor-watch"><img src="https://img.shields.io/npm/dm/backdoor-watch?color=555" alt="npm downloads"></a>
  &nbsp;
  <img src="https://img.shields.io/badge/macOS%20%7C%20Linux%20%7C%20Windows-read--only-444" alt="macOS, Linux and Windows, read-only">
  &nbsp;
  <a href="https://github.com/sponsors/prosamik"><img src="https://img.shields.io/badge/Sponsor-%E2%9D%A4-db61a2?logo=githubsponsors&logoColor=white" alt="Sponsor on GitHub"></a>
</p>

# backdoor-watch

backdoor-watch is a read-only security scan for **macOS, Linux and Windows**. It looks for anything that could let someone outside your network into your files, your devices, your camera, microphone or screen.

It ranks every finding by **who can get in**. It can run every 6 hours and notify you when something new shows up. It never changes or deletes anything.

```bash
npx backdoor-watch scan                 # scan now
npx backdoor-watch schedule --every 6   # scan every 6 hours and notify
```

## What it checks

| Area | macOS | Linux | Windows |
|---|---|---|---|
| Inbound connections from internet IPs to your open ports | ✓ | ✓ | ✓ |
| Ports open to the network, flagged EXTERNAL on public-IP hosts | ✓ | ✓ (+ Docker published ports) | ✓ |
| Tunnels and remote-control tools: ngrok, cloudflared, tailscale, frp, chisel, TeamViewer, AnyDesk, RustDesk, VNC ... | ✓ | ✓ | ✓ |
| Reverse shells: `ssh -R`, `nc -l`, `/dev/tcp`, encoded PowerShell | ✓ | ✓ | ✓ |
| Camera / microphone / screen recording use, escalated when the app talks to the internet | privacy-indicator log | `/dev/video*`, `/dev/snd`, PulseAudio/PipeWire | CapabilityAccessManager log |
| Built-in remote access: SSH, Screen Sharing/VNC, RDP, ARD, WinRM, SMB shares, Remote Assistance | ✓ | ✓ (+ sshd password/root login) | ✓ |
| Authorized SSH keys | ✓ | ✓ | ✓ |
| Remote management: MDM, configuration profiles, proxies | ✓ | proxy | MDM, proxy, WinHTTP |
| Persistence | LaunchAgents/Daemons, StartupItems, cron, login hooks, kexts, system extensions | systemd units, cron, rc.local, ld.so.preload | Run keys, Startup folder, scheduled tasks, services, WMI consumers |
| Malware signs | unsigned / temp-path processes | deleted-binary, fileless (memfd), temp-path processes, UID-0 accounts | temp-path processes, Defender exclusions |
| Protection state | SIP, Gatekeeper, FileVault, firewall | firewall (root) | Defender, firewall, UAC |
| Devices on your network, plus risky ports on them (Telnet, ADB, RDP, VNC, TR-069, backdoor ports) | ✓ | ✓ | ✓ |

## Severity

- **EXTERNAL**: something **outside your network** has or had a path in. You get a loud alert.
- **LAN**: reachable only from devices on your own network.
- **LOCAL**: on this machine only, with no network exposure.

Every finding has a stable key. A finding you haven't acknowledged is marked ★ and triggers a notification. Once you've reviewed findings, acknowledge them so you're alerted only about changes:

```bash
backdoor-watch accept                      # everything in the last scan is expected
backdoor-watch accept tool:cloudflared     # just one finding (key or key prefix)
```

## Commands

```
scan [--json] [--no-lan] [--notify]   run a scan
accept [key|prefix|severity ...]      acknowledge findings
reset                                 forget acknowledgements
schedule [--every 6] [--webhook URL] [--notify external]
unschedule | status | report | install-skill
```

`schedule` copies the tool to `~/.backdoor-watch/app`, so it keeps working after the npx cache is cleared. It then adds a **cron** entry on macOS/Linux or a **Task Scheduler** task on Windows.

Notifications use the platform's own system:
- macOS: Notification Center, plus an alert dialog for EXTERNAL findings
- Linux: `notify-send` and syslog
- Windows: a toast notification

On headless servers, add `--webhook` to send alerts to Slack, Discord or ntfy.

`scan` exits with `2` for new EXTERNAL findings, `1` for other new findings, and `0` when nothing is new, so you can use it in CI.

## Claude Code skill

```bash
npx backdoor-watch install-skill   # installs into ~/.claude/skills/backdoor-watch
```

Then ask Claude: *"check my computer for backdoors"*.

## Notes

- **Read-only by design.** Removing anything is left to you.
- **Linux:** run with `sudo` to see other users' processes, firewall rules and root's SSH keys.
- **macOS:** reading the list of camera/mic permission grants needs Full Disk Access. For scheduled scans, grant it to `/usr/sbin/cron`, then reboot.
- **Network sweep:** it only runs on private networks (192.168.x / 10.x), never from public servers. It touches only your local /24.
- **Inside vs outside:** a scan from inside your network can't prove what the internet can reach. Probe your public IP from an outside machine to confirm.

## License

MIT
