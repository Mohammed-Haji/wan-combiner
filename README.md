# WAN Combiner

**Use all your internet lines at once on Windows.**

WAN Combiner uses several internet connections on one Windows PC at the same time: cable, Wi-Fi, USB Wi-Fi adapters and phone hotspots. If the lines are *different* internet connections, like home fibre plus a 4G/5G hotspot, their speeds add up for browsing, apps and downloads.

It was built in Erbil, Kurdistan Region of Iraq, where many homes and small businesses have several slow or unstable lines but no money for a load-balancing router. WAN Combiner turns a normal Windows PC and a cheap USB Wi-Fi dongle into one.

![WAN Combiner screenshot](docs/screenshot.png)

- **One Python file, standard library only.** No `pip install`, no driver, no account.
- Windows 10/11.

---

## Features

- **Live speed** of every line, plus the combined total and a live graph
- **Weights**: choose what % of traffic each line gets
- **✨ Adjust best**: tests every line alone and then all together, and sets the best weights in one click
- **Live test**: keeps testing and re-balancing nonstop
- **Fast download**: paste a file link, and the file is split into 4 MB pieces downloaded over all lines at once, so even a single file gets the combined speed
- **Browsing & apps**: a local SOCKS5 proxy (`127.0.0.1:1080`) that sends each new connection to the least-busy healthy line
- **↗ Open combined browser**: a separate Chrome/Edge window that uses all your lines. Your normal browser isn't changed.
- **Automatic failover**: lines are health-checked every few seconds; dead ones are skipped and come back when they recover
- **＋ Add Wi-Fi line**: connect each Wi-Fi adapter to its own network from inside the app (up to 5 Wi-Fi lines)
- **SAME ROUTER / SAME LINE tags**: warns when two lines actually share one internet connection
- **Diagnose**: step-by-step check of every line, with a report you can copy
- **Tray icon**: closing the window keeps it running near the clock. Right-click for Adjust best, Start with Windows and Exit.

## How it works

WAN Combiner binds outgoing connections to a specific network adapter (Windows `IP_UNICAST_IF`). It uses that in two ways:

1. **Proxy mode**: every new connection through the SOCKS5 proxy goes out of one of your lines, so many tabs and apps spread across all of them.
2. **Fast download mode**: one file is fetched in parallel pieces using HTTP range requests, each piece over a different line.

## When it helps (and when it doesn't)

| Your setup | Result |
|---|---|
| Lines are **different** internet connections (e.g. fibre + 4G hotspot) | ✅ Speeds add up |
| Two Wi-Fi bands (2.4 GHz / 5 GHz) of the **same** router | ⚠️ Same internet line. Only helps if the Wi-Fi signal is the bottleneck. |
| Many tabs, apps, or **Fast download** | ✅ Faster |
| One single stream (one video, one game) | ❌ Uses one line |

## Quick start

1. Install [Python 3](https://www.python.org/downloads/) and tick **"Add python.exe to PATH"**. (Not needed if you download the `.exe` from [Releases](../../releases).)
2. Double-click **`Start WAN Combiner.bat`**.
3. Connect each adapter to a different line. Use **＋ Add Wi-Fi line** for extra USB Wi-Fi adapters.
4. Press **✨ Adjust best** and wait about 15 seconds.
5. Browse with **↗ Open combined browser**, or use **Fast download** for big files.

### Using it with other apps

Set a **SOCKS5** proxy: host `127.0.0.1`, port `1080`, and tick **"Proxy DNS"** if the app has it.

**Firefox:** Settings → Network Settings → Manual proxy configuration → SOCKS Host `127.0.0.1`, Port `1080`, SOCKS v5, tick *Proxy DNS when using SOCKS v5*.

Keep WAN Combiner running while you use it.

## Build your own .exe

Double-click **`Build EXE.bat`**. It installs PyInstaller and creates `dist\WAN Combiner.exe`.

## Good to know

- **One Wi-Fi card connects to one network at a time.** For more Wi-Fi networks, plug in USB Wi-Fi adapters.
- Wi-Fi passwords are saved by Windows (as normal Wi-Fi profiles), never by this app. Scanning needs Windows Location turned on.
- Some sites (banking, logins) may log you out, because your requests come from different internet addresses.
- **Live test downloads test data nonstop** (several GB per hour). Avoid it on limited mobile data.
- Speed tests use Cloudflare's public speed-test server.
- Virtual adapters (VPN/TUN) are marked **VIRTUAL** and switched off by default, because they run over your real lines.
- Your switches and weights are saved in `%USERPROFILE%\.wan_combiner.json`.

## Troubleshooting

- **No speed gain:** check that your lines are really different connections. The app tags lines that share a router.
- **A line fails in Adjust best:** press **Diagnose**, then copy the report into a new [issue](../../issues).
- **Port 1080 is busy:** another proxy or VPN app is using it. Close that app and start again.

## Contributing

Issues and pull requests are welcome, especially:

- Testing with different adapters, ISPs and countries
- Translations (Kurdish, Arabic and others)
- Bug reports with the **Diagnose** report or a screenshot

Please open an issue first for big changes.

## License

[MIT](LICENSE) © 2026 Mohammed Haji
