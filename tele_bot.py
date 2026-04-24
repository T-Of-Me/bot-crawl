#!/usr/bin/env python3
# tele_bot.py — CVE Hunter Telegram Bot
# Dependencies: pip install python-telegram-bot
#
# Commands:
#   /hunt <product> <year> <version>               — bắt đầu hunt
#   /stop <product> <year> <version>               — dừng hunt
#   /list                                          — xem hunts đang chạy
#   /master_hunt <product> <year> <version> <min>  — hunt lặp lại mỗi N phút
#   /master_stop <product> <year> <version> <min>  — dừng master hunt
#   /master_list                                   — xem master hunts
#
# Usage:
#   BOT_TOKEN=xxx python tele_bot.py

import asyncio
import json
import os
import subprocess
import sys
from telegram import Update, InputFile
from telegram.ext import Application, CommandHandler, ContextTypes

# ── Config ────────────────────────────────────────────────────────────────────
BOT_TOKEN = os.environ.get("BOT_TOKEN", "YOUR_BOT_TOKEN_HERE")

# Tìm Python để chạy script con
def _find_python() -> str:
    # Nếu đang chạy dưới dạng .exe (PyInstaller frozen), tìm python.exe từ hệ thống
    if getattr(sys, "frozen", False):
        import shutil
        for name in ("python", "python3", "py"):
            p = shutil.which(name)
            if p:
                return p
        # Thử đường dẫn phổ biến trên Windows
        for path in [
            r"C:\Python312\python.exe", r"C:\Python311\python.exe",
            r"C:\Python310\python.exe",
            os.path.expanduser(r"~\AppData\Local\Programs\Python\Python312\python.exe"),
            os.path.expanduser(r"~\AppData\Local\Programs\Python\Python311\python.exe"),
        ]:
            if os.path.exists(path):
                return path
        return "python"  # fallback
    return sys.executable  # đang chạy trực tiếp bằng Python

# Thư mục chứa scripts (cạnh exe hoặc cạnh .py)
if getattr(sys, "frozen", False):
    _BASE_DIR = os.path.dirname(sys.executable)
else:
    _BASE_DIR = os.path.dirname(os.path.abspath(__file__))

VENV_PYTHON = _find_python()
SCRIPT_PATH = os.path.join(_BASE_DIR, "duckduckgo_cve_batch.py")
WORK_DIR    = _BASE_DIR
STATUS_INTERVAL = 30  # giây

# ── State ─────────────────────────────────────────────────────────────────────
active_hunts: dict = {}   # key: (product, year, version)
master_hunts: dict = {}   # key: (product, year, version, interval_min)

# ── Helpers ───────────────────────────────────────────────────────────────────
def _safe(s: str) -> str:
    return s.replace(" ", "_").replace("/", "-")

def _hunt_key(p, y, v):
    return (p.lower(), str(y), str(v))

def _master_key(p, y, v, i):
    return (p.lower(), str(y), str(v), str(i))

def _progress_file(p, y, v) -> str:
    return os.path.join(WORK_DIR, f"ddg_progress_{_safe(p)}_{y}_{v}.json")

def _output_file(p, y, v) -> str:
    return os.path.join(WORK_DIR, f"{_safe(p)}_{y}_{v}_ddg_results.json")

def _log_file(p, y, v) -> str:
    return os.path.join(WORK_DIR, f"hunt_{_safe(p)}_{y}_{v}.log")

def _parse_args(args: list[str], n=3):
    """Strip quotes, trả về tuple n phần tử hoặc None."""
    clean = [a.strip('"').strip("'") for a in args]
    if len(clean) < n:
        return None
    return tuple(clean[:n])

def _read_stats(p, y, v) -> dict:
    pf = _progress_file(p, y, v)
    empty = {"cve_count": 0, "poc_count": 0, "link_count": 0,
             "article_count": 0, "queries_done": 0, "total_queries": 0}
    try:
        with open(pf) as f:
            data = json.load(f)
    except Exception:
        return empty

    all_cve      = data.get("all_cve", {})
    completed    = data.get("completed", [])
    total        = data.get("total_queries", 0)

    cve_count = len(all_cve)
    poc_count = link_count = article_count = 0

    POC_SIGNALS  = ("exploit-db", "/poc", "proof-of-concept", "exploit")
    INFRA_DOMAINS = ("nvd.nist.gov", "cvedetails.com", "cve.mitre.org",
                     "github.com", "duckduckgo.com")

    for cve_id, links in all_cve.items():
        for lnk in links:
            link_count += 1
            if any(s in lnk.lower() for s in POC_SIGNALS):
                poc_count += 1
            if not any(d in lnk for d in INFRA_DOMAINS):
                article_count += 1

    return {
        "cve_count": cve_count,
        "poc_count": poc_count,
        "link_count": link_count,
        "article_count": article_count,
        "queries_done": len(completed),
        "total_queries": total,
    }

def _fmt_status(p, y, v, stats, icon="📊") -> str:
    done  = stats.get("queries_done", 0)
    total = stats.get("total_queries", "?")
    bar   = f"{done}/{total}"
    return (
        f"{icon} *Hunt Status* `{p} {v} {y}`\n"
        f"├ CVEs found : `{stats['cve_count']}`\n"
        f"├ POCs       : `{stats['poc_count']}`\n"
        f"├ Total links: `{stats['link_count']}`\n"
        f"├ Articles   : `{stats['article_count']}`\n"
        f"└ Progress   : `{bar}` queries"
    )

# ── Process management ────────────────────────────────────────────────────────
def _start_proc(p, y, v) -> subprocess.Popen:
    pf  = _progress_file(p, y, v)
    out = _output_file(p, y, v)
    for f in (pf, out):
        if os.path.exists(f):
            os.remove(f)

    log = open(_log_file(p, y, v), "w")
    return subprocess.Popen(
        [
            VENV_PYTHON, SCRIPT_PATH,
            p, y, v,
            "--vps",
            "--progress-file", pf,
        ],
        stdout=log, stderr=log,
        cwd=WORK_DIR,
    )

# ── Background tasks ──────────────────────────────────────────────────────────
async def _status_loop(app, chat_id, p, y, v, key):
    """Gửi status mỗi STATUS_INTERVAL giây."""
    while key in active_hunts:
        await asyncio.sleep(STATUS_INTERVAL)
        if key not in active_hunts:
            break
        stats = _read_stats(p, y, v)
        try:
            await app.bot.send_message(
                chat_id=chat_id,
                text=_fmt_status(p, y, v, stats),
                parse_mode="Markdown",
            )
        except Exception:
            pass

async def _send_summary(app, chat_id, p, y, v):
    """Gửi summary + file JSON."""
    stats = _read_stats(p, y, v)
    msg = (
        f"✅ *Hunt Complete!* `{p} {v} {y}`\n\n"
        f"├ Total CVEs : `{stats['cve_count']}`\n"
        f"├ POCs found : `{stats['poc_count']}`\n"
        f"├ Total links: `{stats['link_count']}`\n"
        f"└ Articles   : `{stats['article_count']}`"
    )
    await app.bot.send_message(chat_id=chat_id, text=msg, parse_mode="Markdown")

    out = _output_file(p, y, v)
    if os.path.exists(out):
        try:
            with open(out, "rb") as f:
                await app.bot.send_document(
                    chat_id=chat_id,
                    document=InputFile(f, filename=os.path.basename(out)),
                    caption=f"📄 {p} {v} {y} — CVE Results",
                )
        except Exception as e:
            await app.bot.send_message(chat_id=chat_id, text=f"⚠️ Không gửi được file: {e}")

async def _wait_hunt(app, chat_id, p, y, v, key, proc):
    """Chờ process xong → gửi summary."""
    loop = asyncio.get_event_loop()
    await loop.run_in_executor(None, proc.wait)

    if key not in active_hunts:
        return  # đã bị stop thủ công
    del active_hunts[key]
    await _send_summary(app, chat_id, p, y, v)

# ── /hunt ─────────────────────────────────────────────────────────────────────
async def hunt(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    parsed = _parse_args(ctx.args or [])
    if not parsed:
        await update.message.reply_text(
            "Usage: `/hunt <product> <year> <version>`\n"
            "Ví dụ: `/hunt nginx-ui 2026 2.3.3`",
            parse_mode="Markdown",
        )
        return

    p, y, v = parsed
    key     = _hunt_key(p, y, v)
    chat_id = update.effective_chat.id

    if key in active_hunts:
        await update.message.reply_text(
            f"⚠️ Hunt `{p} {v} {y}` đang chạy rồi!", parse_mode="Markdown"
        )
        return

    proc = _start_proc(p, y, v)
    active_hunts[key] = {"proc": proc, "chat_id": chat_id, "p": p, "y": y, "v": v}

    await update.message.reply_text(
        f"🚀 *Hunt started!* `{p} {v} {y}`\n\n"
        f"Commands:\n"
        f"• `/list` — xem hunts đang chạy\n"
        f"• `/stop {p} {y} {v}` — dừng hunt này\n\n"
        f"_Cập nhật trạng thái mỗi {STATUS_INTERVAL}s..._",
        parse_mode="Markdown",
    )

    app = ctx.application
    asyncio.create_task(_status_loop(app, chat_id, p, y, v, key))
    asyncio.create_task(_wait_hunt(app, chat_id, p, y, v, key, proc))

# ── /stop ─────────────────────────────────────────────────────────────────────
async def stop(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    parsed = _parse_args(ctx.args or [])
    if not parsed:
        await update.message.reply_text("Usage: `/stop <product> <year> <version>`", parse_mode="Markdown")
        return

    p, y, v = parsed
    key     = _hunt_key(p, y, v)

    if key not in active_hunts:
        await update.message.reply_text(
            f"❌ Không tìm thấy hunt `{p} {v} {y}`", parse_mode="Markdown"
        )
        return

    proc = active_hunts.pop(key)["proc"]
    proc.terminate()

    await update.message.reply_text(f"🛑 Đã dừng `{p} {v} {y}`", parse_mode="Markdown")
    await _send_summary(ctx.application, update.effective_chat.id, p, y, v)

# ── /list ─────────────────────────────────────────────────────────────────────
async def list_hunts(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    lines = []

    if active_hunts:
        lines.append("*Active hunts:*")
        for key, info in active_hunts.items():
            p, y, v = info["p"], info["y"], info["v"]
            s = _read_stats(p, y, v)
            lines.append(
                f"  • `{p} {v} {y}` — "
                f"{s['cve_count']} CVEs | {s['queries_done']}/{s['total_queries']} queries"
            )

    if master_hunts:
        lines.append("\n*Master hunts:*")
        for key, info in master_hunts.items():
            p, y, v, i = info["p"], info["y"], info["v"], info["interval"]
            lines.append(f"  • `{p} {v} {y}` — mỗi {i} phút")

    if not lines:
        await update.message.reply_text("📭 Không có hunt nào đang chạy.")
        return

    await update.message.reply_text("\n".join(lines), parse_mode="Markdown")

# ── /master_hunt ──────────────────────────────────────────────────────────────
async def _master_loop(app, chat_id, p, y, v, interval_min, key):
    run_num = 0
    while key in master_hunts:
        run_num += 1
        proc = _start_proc(p, y, v)

        loop = asyncio.get_event_loop()
        await loop.run_in_executor(None, proc.wait)

        if key not in master_hunts:
            break

        # Notify cuối mỗi lần chạy
        stats = _read_stats(p, y, v)
        msg   = (
            f"🔄 *Master Hunt #{run_num}* `{p} {v} {y}`\n\n"
            + "\n".join(_fmt_status(p, y, v, stats).split("\n")[1:])
        )
        try:
            await app.bot.send_message(chat_id=chat_id, text=msg, parse_mode="Markdown")
            out = _output_file(p, y, v)
            if os.path.exists(out):
                with open(out, "rb") as f:
                    await app.bot.send_document(
                        chat_id=chat_id,
                        document=InputFile(f, filename=f"run{run_num}_{os.path.basename(out)}"),
                        caption=f"Run #{run_num} — {p} {v} {y}",
                    )
        except Exception:
            pass

        # Chờ đến lần chạy tiếp theo
        if key in master_hunts:
            await asyncio.sleep(interval_min * 60)

async def master_hunt(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    args = ctx.args or []
    parsed = _parse_args(args, n=4)
    if not parsed:
        await update.message.reply_text(
            "Usage: `/master_hunt <product> <year> <version> <interval_min>`\n"
            "Ví dụ: `/master_hunt nginx-ui 2026 2.3.3 30`",
            parse_mode="Markdown",
        )
        return

    p, y, v, interval_raw = parsed
    try:
        interval = int(interval_raw.replace("min", "").replace("m", ""))
    except ValueError:
        await update.message.reply_text("❌ Interval phải là số (phút). Ví dụ: 30")
        return

    key     = _master_key(p, y, v, interval)
    chat_id = update.effective_chat.id

    if key in master_hunts:
        await update.message.reply_text("⚠️ Master hunt này đang chạy rồi!")
        return

    master_hunts[key] = {"p": p, "y": y, "v": v, "interval": interval, "chat_id": chat_id}

    await update.message.reply_text(
        f"⚙️ *Master Hunt started!* `{p} {v} {y}`\n"
        f"Chạy mỗi `{interval}` phút — thông báo sau mỗi lần hoàn thành.\n\n"
        f"Commands:\n"
        f"• `/master_list`\n"
        f"• `/master_stop {p} {y} {v} {interval}`",
        parse_mode="Markdown",
    )

    asyncio.create_task(_master_loop(ctx.application, chat_id, p, y, v, interval, key))

# ── /master_stop ──────────────────────────────────────────────────────────────
async def master_stop(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    args   = ctx.args or []
    parsed = _parse_args(args, n=4)
    if not parsed:
        await update.message.reply_text(
            "Usage: `/master_stop <product> <year> <version> <interval_min>`",
            parse_mode="Markdown",
        )
        return

    p, y, v, interval_raw = parsed
    try:
        interval = int(interval_raw.replace("min", "").replace("m", ""))
    except ValueError:
        interval = 0

    key = _master_key(p, y, v, interval)
    if key not in master_hunts:
        await update.message.reply_text("❌ Không tìm thấy master hunt này.")
        return

    del master_hunts[key]
    await update.message.reply_text(
        f"🛑 Đã dừng master hunt `{p} {v} {y}` (mỗi {interval} phút)",
        parse_mode="Markdown",
    )

# ── /master_list ──────────────────────────────────────────────────────────────
async def master_list(update: Update, ctx: ContextTypes.DEFAULT_TYPE):
    if not master_hunts:
        await update.message.reply_text("📭 Không có master hunt nào.")
        return

    lines = ["*Master Hunts:*"]
    for key, info in master_hunts.items():
        p, y, v, i = info["p"], info["y"], info["v"], info["interval"]
        lines.append(f"  • `{p} {v} {y}` — mỗi {i} phút")

    await update.message.reply_text("\n".join(lines), parse_mode="Markdown")

# ── Main ──────────────────────────────────────────────────────────────────────
def main():
    if BOT_TOKEN == "YOUR_BOT_TOKEN_HERE":
        print("[!] Chưa set BOT_TOKEN!\n"
              "    Cách 1: export BOT_TOKEN=xxx && python tele_bot.py\n"
              "    Cách 2: sửa dòng BOT_TOKEN trong file này", file=sys.stderr)
        sys.exit(1)

    app = Application.builder().token(BOT_TOKEN).build()
    app.add_handler(CommandHandler("hunt",        hunt))
    app.add_handler(CommandHandler("stop",        stop))
    app.add_handler(CommandHandler("list",        list_hunts))
    app.add_handler(CommandHandler("master_hunt", master_hunt))
    app.add_handler(CommandHandler("master_stop", master_stop))
    app.add_handler(CommandHandler("master_list", master_list))

    print("[*] CVE Hunter Bot started. Ctrl+C để dừng.", file=sys.stderr)
    app.run_polling(drop_pending_updates=True)

if __name__ == "__main__":
    main()
