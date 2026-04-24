# bot-crawl — CVE Hunter Toolkit

A CVE hunting toolkit that uses DuckDuckGo to discover vulnerabilities, exploits, and PoCs for specific software products/versions. Includes a Telegram bot interface and a Tkinter terminal UI.

---

## Features

- **DuckDuckGo-based crawling** — avoids datacenter IP blocks from Google
- **Multi-query engine** — 20+ targeted queries per hunt (NVD, GitHub, Exploit-DB, SecurityAffairs, ...)
- **CVE / GHSA extraction** — auto-extracts CVE IDs and GitHub Advisory IDs from results
- **PoC detection** — flags results containing proof-of-concept / exploit content
- **Telegram Bot** — hunt remotely via `/hunt`, `/stop`, `/list`, `/master_hunt`
- **Terminal UI** (`store_ui.py`) — hacker-style Tkinter interface with live crawl output
- **Year range support** — crawl across multiple years (`2024-2026`)
- **JSON output** — structured results with URL, title, CVEs found, PoC flag

---

## Components

| File | Description |
|------|-------------|
| `store.py` | Core DuckDuckGo CVE batch crawler (headless Playwright) |
| `store_ui.py` | Tkinter terminal UI wrapping the crawler with live output |
| `tele_bot.py` | Telegram bot interface — run hunts remotely via chat commands |

---

## Requirements

```bash
pip install python-telegram-bot playwright beautifulsoup4
playwright install chromium
```

---

## Usage

### CLI Crawler (`store.py`)

```bash
python store.py <product> <year> <version> [--start N] [--vps]
```

**Examples:**
```bash
python store.py "apache" 2026 2.4.59
python store.py "roundcube" 2024-2026 1.6.1
python store.py "nginx-ui" 2026 2.3.3 --vps
```

- `--start N` — resume from query index N (for interrupted hunts)
- `--vps` — enable VPS-optimized mode (longer delays, stealth headers)

Output is saved as `<product>_<year>_<version>_raw.json` and `_final.json`.

---

### Terminal UI (`store_ui.py`)

```bash
python store_ui.py
```

Fill in product, year range, and version in the GUI, then click **Start Hunt**. Live results stream to the terminal panel.

---

### Telegram Bot (`tele_bot.py`)

```bash
BOT_TOKEN=<your_token> python tele_bot.py
```

**Bot commands:**

| Command | Description |
|---------|-------------|
| `/hunt <product> <year> <version>` | Start a CVE hunt |
| `/stop <product> <year> <version>` | Stop an active hunt |
| `/list` | Show all running hunts |
| `/master_hunt <product> <year> <version> <min>` | Repeat hunt every N minutes |
| `/master_stop <product> <year> <version> <min>` | Stop a master hunt |
| `/master_list` | Show all master hunts |

When a hunt finishes, the bot sends the result JSON file directly to the chat.

---

## Output Format

```json
{
  "url": "https://github.com/...",
  "title": "RCE in Apache 2.4.59",
  "snippet": "CVE-2026-XXXX remote code execution ...",
  "cves": ["CVE-2026-XXXX"],
  "ghsa": [],
  "is_poc": true,
  "query": "apache 2.4.59 CVE 2026"
}
```

---

## Sample Results

Results included in this repo for reference:

- `apache_2023_2026_2.4.59_final.json`
- `roundcube_2020_2026_1.6.1_final.json`
- `nginx-ui_2026_2.3.3_final.json`
- `Microsoft_ASP.NET_2026_4.0.30319_final.json`

---

## Legal Disclaimer

This tool is intended for **authorized security research, bug bounty hunting, and educational purposes only**. Do not use against targets without explicit permission.

---

## License

MIT
