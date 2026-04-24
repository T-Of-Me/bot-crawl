"""
store_ui.py — Hacker Terminal UI
Phase 1: Crawl DuckDuckGo → CVE links
Phase 2: Master-checker → filter by keywords
"""

import json
import os
import queue
import re
import sys
import threading
import time
import random
import webbrowser
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox

URL_RE = re.compile(r'https?://[^\s\]\[\)\(\"\'<>\|]{8,}')

# Thư mục chứa script — dùng làm nơi lưu file mặc định
_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))


# ── Version / year helpers ─────────────────────────────────────────────────────
def _parse_year_range(text: str) -> list[str]:
    """
    '2026'       → ['2026']
    '2024-2026'  → ['2024', '2025', '2026']
    """
    text = text.strip()
    m = re.match(r'^(\d{4})\s*[-–]\s*(\d{4})$', text)
    if m:
        y1, y2 = int(m.group(1)), int(m.group(2))
        return [str(y) for y in range(min(y1, y2), max(y1, y2) + 1)]
    if re.match(r'^\d{4}$', text):
        return [text]
    return []


def _parse_ver(s: str):
    """'2.3.3' → (2, 3, 3) ; None nếu không parse được."""
    parts = re.findall(r'\d+', s)
    return tuple(int(x) for x in parts[:4]) if parts else None


def _ver_le(a: tuple, b: tuple) -> bool:
    """a <= b — padding 0 cho tuple ngắn hơn."""
    n = max(len(a), len(b))
    return (a + (0,) * (n - len(a))) <= (b + (0,) * (n - len(b)))


def _version_in_range(content: str, target: str) -> bool:
    """
    True nếu target_version:
    - Xuất hiện trực tiếp trong content, HOẶC
    - Nằm trong khoảng version được mô tả (before X, <= X, X-Y, wildcard 2.3.x…)
    """
    low = content.lower()
    tv  = _parse_ver(target)

    # 1. Exact match
    if target.lower() in low:
        return True

    if not tv:
        return False

    # 2. Upper-bound patterns — "before/prior to/up to/through/< X.Y.Z"
    upper_pats = [
        r'(?:before|prior\s+to|up\s+to|through|earlier\s+than)\s+v?(\d[\d.]+\d)',
        r'(?:<=?|≤)\s*v?(\d[\d.]+\d)',
        r'v?(\d[\d.]+\d)\s+and\s+(?:earlier|below|prior|before)',
        r'up\s+to\s+(?:and\s+including\s+)?v?(\d[\d.]+\d)',
        r'versions?\s+(?:up\s+to|through|before|prior\s+to|earlier\s+than)\s+v?(\d[\d.]+\d)',
        r'affects?\s+v?(\d[\d.]+\d)\s+and\s+(?:earlier|below)',
    ]
    for pat in upper_pats:
        for m in re.finditer(pat, low):
            ub = _parse_ver(m.group(1))
            if ub and _ver_le(tv, ub):
                return True

    # 3. Range patterns — "X.Y.A to/through/- X.Y.B"
    range_pats = [
        r'v?(\d[\d.]+\d)\s+(?:to|through|–|-)\s+v?(\d[\d.]+\d)',
        r'from\s+v?(\d[\d.]+\d)\s+(?:to|through|until)\s+v?(\d[\d.]+\d)',
        r'v?(\d[\d.]+\d)\s*[-–]\s*v?(\d[\d.]+\d)',
    ]
    for pat in range_pats:
        for m in re.finditer(pat, low):
            lb2 = _parse_ver(m.group(1))
            ub2 = _parse_ver(m.group(2))
            if lb2 and ub2 and _ver_le(lb2, tv) and _ver_le(tv, ub2):
                return True

    # 4. Wildcard — "2.3.x" hoặc "2.3.*"
    for m in re.finditer(r'v?(\d+(?:\.\d+)+)\.[x*]', low):
        prefix = m.group(1)
        if target.lower().startswith(prefix + ".") or target.lower() == prefix:
            return True

    return False

sys.argv = ["store.py"]
import store

# ── Palette ───────────────────────────────────────────────────────────────────
BG       = "#090909"       # gần đen tuyệt đối
BG2      = "#0d0d0d"       # panel nền
BG3      = "#111111"       # input / tree nền
GREEN    = "#00ff41"       # matrix green chính
GREEN2   = "#00c832"       # green tối hơn
AMBER    = "#ffb000"       # phase 2 / warning
RED      = "#ff2222"       # lỗi / drop
CYAN     = "#00e5ff"       # highlight
DIM      = "#1a3a1a"       # border dim
DIMTEXT  = "#2e6b2e"       # text mờ
FG       = "#c8ffc8"       # text thường (green nhạt)
MONO     = ("Courier New", 9)
MONO_BIG = ("Courier New", 11, "bold")
MONO_HDR = ("Courier New", 13, "bold")

BANNER = (
    "  ██████╗██╗   ██╗███████╗    ██╗  ██╗██╗   ██╗███╗   ██╗████████╗███████╗██████╗  \n"
    " ██╔════╝██║   ██║██╔════╝    ██║  ██║██║   ██║████╗  ██║╚══██╔══╝██╔════╝██╔══██╗ \n"
    " ██║     ██║   ██║█████╗      ███████║██║   ██║██╔██╗ ██║   ██║   █████╗  ██████╔╝ \n"
    " ██║     ╚██╗ ██╔╝██╔══╝      ██╔══██║██║   ██║██║╚██╗██║   ██║   ██╔══╝  ██╔══██╗ \n"
    " ╚██████╗ ╚████╔╝ ███████╗    ██║  ██║╚██████╔╝██║ ╚████║   ██║   ███████╗██║  ██║ \n"
    "  ╚═════╝  ╚═══╝  ╚══════╝    ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝   ╚═╝   ╚══════╝╚═╝  ╚═╝ \n"
)

BOOT_LINES = [
    "[BOOT] Initializing CVE reconnaissance module...",
    "[BOOT] Loading DuckDuckGo search engine adapter...",
    "[BOOT] Playwright browser kernel: READY",
    "[BOOT] Master-Checker payload: ARMED",
    "[SYS ] Terminal session active. Awaiting target input.",
    "─" * 88,
]


class RedirectStream:
    def __init__(self, q: queue.Queue, tag: str = "log"):
        self._q, self._tag = q, tag

    def write(self, text: str):
        if text.strip():
            self._q.put((self._tag, text.rstrip()))

    def flush(self):
        pass


# ══════════════════════════════════════════════════════════════════════════════
class TelegramBot:
    """
    Telegram bot nhẹ dùng urllib (không cần thư viện ngoài).
    - Polling getUpdates để nhận lệnh
    - sendMessage để gửi kết quả
    Commands được hỗ trợ:
        /hunt <product> <year> <version>
        /status
        /stop
    """
    API = "https://api.telegram.org/bot{token}/{method}"

    def __init__(self, token: str, on_command, proxy: str = "", log_cb=None):
        self.token      = token.strip()
        self.on_command = on_command
        self.proxy      = proxy.strip()
        self._log_cb    = log_cb or (lambda msg: None)
        self._running   = False
        self._thread    = None
        self._offset    = 0

    # ── public ─────────────────────────────────────────────────────────────────
    def start(self) -> tuple[bool, str]:
        """Kiểm tra kết nối + token. Trả về (ok, error_message)."""
        info = self._call("getMe")
        if info is None:
            return False, "Không kết nối được api.telegram.org — kiểm tra proxy/firewall"
        if not info.get("ok"):
            desc = info.get("description", "Token không hợp lệ")
            return False, desc
        self._running = True
        self._thread  = threading.Thread(target=self._poll_loop, daemon=True)
        self._thread.start()
        return True, ""

    def stop(self):
        self._running = False

    def send(self, chat_id, text: str, parse_mode="HTML") -> bool:
        """Gửi tin nhắn. Tự cắt nếu > 4096 ký tự (giới hạn Telegram)."""
        if not chat_id:
            return False
        chunks = [text[i:i+4000] for i in range(0, len(text), 4000)]
        ok = True
        for chunk in chunks:
            r = self._call("sendMessage", {
                "chat_id": chat_id,
                "text": chunk,
                "parse_mode": parse_mode,
                "disable_web_page_preview": True,
            })
            if not r or not r.get("ok"):
                ok = False
        return ok

    def bot_name(self) -> str:
        info = self._call("getMe")
        if info and info.get("ok"):
            return "@" + info["result"].get("username", "unknown")
        return "unknown"

    def send_document(self, chat_id, file_path: str, caption: str = "") -> bool:
        """Upload và gửi file lên Telegram qua multipart/form-data."""
        import urllib.request, ssl, json as _json
        if not chat_id or not os.path.exists(file_path):
            return False
        url = self.API.format(token=self.token, method="sendDocument")
        boundary = "----TGBotBoundary"
        filename = os.path.basename(file_path)
        with open(file_path, "rb") as f:
            file_data = f.read()

        def field(name, value):
            return (f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n"
                    f"{value}\r\n").encode()

        body = (
            field("chat_id", str(chat_id)) +
            field("caption", caption) +
            field("parse_mode", "HTML") +
            (f"--{boundary}\r\nContent-Disposition: form-data; name=\"document\"; "
             f"filename=\"{filename}\"\r\nContent-Type: application/json\r\n\r\n").encode() +
            file_data + b"\r\n" +
            f"--{boundary}--\r\n".encode()
        )
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE
        req = urllib.request.Request(url, data=body,
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"})
        try:
            opener = self._make_opener()
            with opener.open(req, timeout=60) as resp:
                r = _json.loads(resp.read().decode())
                return bool(r.get("ok"))
        except Exception as e:
            self._last_error = str(e)
            return False

    # ── internal ───────────────────────────────────────────────────────────────
    def _make_opener(self):
        import urllib.request, ssl
        # Bỏ qua SSL verify để tránh lỗi self-signed cert (SSL inspection/MITM)
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE
        https_handler = urllib.request.HTTPSHandler(context=ssl_ctx)

        if not self.proxy:
            return urllib.request.build_opener(https_handler)
        proxy_url = self.proxy
        # SOCKS5 cần thêm PySocks, dùng urllib ProxyHandler cho HTTP/HTTPS
        if proxy_url.startswith("socks"):
            try:
                import socks, socket
                proto, rest = proxy_url.split("://", 1)
                host, port  = rest.rsplit(":", 1) if ":" in rest else (rest, "1080")
                socks_type  = socks.SOCKS5 if "socks5" in proto else socks.SOCKS4
                socks.set_default_proxy(socks_type, host, int(port))
                socket.socket = socks.socksocket
                return urllib.request.build_opener(https_handler)
            except ImportError:
                pass  # PySocks không có, fallback không proxy
        proxy_handler = urllib.request.ProxyHandler({
            "http":  proxy_url,
            "https": proxy_url,
        })
        return urllib.request.build_opener(proxy_handler, https_handler)

    def _call(self, method: str, params: dict | None = None, timeout: int = 15):
        import urllib.request, urllib.parse
        url = self.API.format(token=self.token, method=method)
        try:
            if params:
                data = urllib.parse.urlencode(params).encode()
                req  = urllib.request.Request(url, data=data)
            else:
                req = urllib.request.Request(url)
            opener = self._make_opener()
            with opener.open(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode())
        except Exception as e:
            self._last_error = str(e)
            return None

    _last_error: str = ""

    def _poll_loop(self):
        POLL_TIMEOUT = 20
        HTTP_TIMEOUT = POLL_TIMEOUT + 10
        consecutive_fails = 0
        while self._running:
            try:
                resp = self._call("getUpdates", {
                    "offset": self._offset,
                    "timeout": POLL_TIMEOUT,
                    "allowed_updates": ["message"],
                }, timeout=HTTP_TIMEOUT)
                if resp is None:
                    consecutive_fails += 1
                    self._log_cb(f"[POLL] getUpdates thất bại #{consecutive_fails}: {self._last_error}")
                    time.sleep(min(consecutive_fails * 2, 30))
                    continue
                consecutive_fails = 0
                if resp.get("ok"):
                    updates = resp.get("result", [])
                    if updates:
                        self._log_cb(f"[POLL] Nhận {len(updates)} update(s)")
                    for upd in updates:
                        self._offset = upd["update_id"] + 1
                        self._handle(upd)
                else:
                    self._log_cb(f"[POLL] Telegram lỗi: {resp.get('description', resp)}")
            except Exception as e:
                self._log_cb(f"[POLL] Exception: {e}")
            time.sleep(1)

    def _handle(self, upd: dict):
        msg     = upd.get("message", {})
        text    = msg.get("text", "").strip()
        chat    = msg.get("chat", {})
        chat_id = chat.get("id")
        user    = msg.get("from", {}).get("username", "unknown")
        self._log_cb(f"[DBG] upd text={repr(text)} chat_id={chat_id} user={user}")
        if not text or not chat_id:
            return
        if text.startswith("/"):
            parts = text.split()
            # strip "/" prefix và @botname suffix, lowercase
            raw_cmd = parts[0].split("@")[0].lower()   # e.g. "/hunt"
            cmd     = raw_cmd if raw_cmd.startswith("/") else "/" + raw_cmd
            args    = parts[1:]
            self._log_cb(f"[DBG] cmd={repr(cmd)} args={args}")
            self.on_command(cmd, args, chat_id, user)


# ══════════════════════════════════════════════════════════════════════════════
class HackerEntry(tk.Frame):
    """Entry với viền ASCII hacker-style."""
    def __init__(self, parent, width=18, default="", **kw):
        super().__init__(parent, bg=BG2, bd=0)
        # bracket prefix
        tk.Label(self, text="[", bg=BG2, fg=GREEN2,
                 font=MONO).pack(side="left")
        self.entry = tk.Entry(self, width=width,
                              bg=BG3, fg=GREEN, insertbackground=GREEN,
                              relief="flat", font=MONO, bd=2,
                              highlightthickness=1,
                              highlightbackground=DIM,
                              highlightcolor=GREEN)
        self.entry.insert(0, default)
        self.entry.pack(side="left")
        tk.Label(self, text="]", bg=BG2, fg=GREEN2,
                 font=MONO).pack(side="left")

    def get(self):  return self.entry.get()
    def insert(self, idx, val): self.entry.insert(idx, val)
    def delete(self, a, b):     self.entry.delete(a, b)


class HackerBtn(tk.Button):
    def __init__(self, parent, text, cmd, color=GREEN, **kw):
        super().__init__(parent, text=text, command=cmd,
                         bg=BG3, fg=color,
                         activebackground=DIM, activeforeground=GREEN,
                         font=("Courier New", 9, "bold"),
                         relief="flat", bd=0,
                         highlightthickness=1,
                         highlightbackground=color,
                         highlightcolor=color,
                         cursor="hand2",
                         padx=10, pady=4, **kw)
        self.bind("<Enter>", lambda e: self.config(bg=DIM))
        self.bind("<Leave>", lambda e: self.config(bg=BG3))


# ══════════════════════════════════════════════════════════════════════════════
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("[ CVE HUNTER v2.0 — DARKNET RECON ]")
        self.geometry("1200x860")
        self.resizable(True, True)
        self.configure(bg=BG)

        self._running      = False
        self._thread       = None
        self._q            = queue.Queue()
        self._all_cve      = {}
        self._phase        = 1
        self._blink_on     = True
        self._url_id       = 0
        self._tree_parents: dict[str, str] = {}
        self._tgbot: TelegramBot | None = None
        self._tg_chat_id   = ""         # default chat để gửi kết quả

        self._build_ui()
        self._boot_sequence()
        self._poll_queue()
        self._blink_cursor()

    # ── UI build ───────────────────────────────────────────────────────────────
    def _build_ui(self):
        # ── ASCII Banner ──
        banner_frame = tk.Frame(self, bg=BG)
        banner_frame.pack(fill="x", padx=0, pady=(8, 0))

        tk.Label(banner_frame, text=BANNER,
                 font=("Courier New", 7, "bold"),
                 bg=BG, fg=GREEN, justify="left",
                 anchor="w").pack(padx=12)

        # Subtitle blinker
        sub_frame = tk.Frame(self, bg=BG)
        sub_frame.pack(fill="x", padx=12)
        tk.Label(sub_frame, text="[ DuckDuckGo CVE Recon + Master Link Checker ]",
                 font=("Courier New", 9), bg=BG, fg=DIMTEXT).pack(side="left")
        self.cursor_lbl = tk.Label(sub_frame, text="█",
                                   font=("Courier New", 10, "bold"),
                                   bg=BG, fg=GREEN)
        self.cursor_lbl.pack(side="left", padx=(4, 0))

        self._sep()

        # ── INPUT PANEL ──
        tk.Label(self, text="┌─[ TARGET CONFIGURATION ]" + "─" * 57 + "┐",
                 font=MONO, bg=BG, fg=GREEN2, anchor="w").pack(fill="x", padx=12)

        inp_outer = tk.Frame(self, bg=BG2,
                             highlightthickness=1,
                             highlightbackground=DIM)
        inp_outer.pack(fill="x", padx=12, pady=1)

        row1 = tk.Frame(inp_outer, bg=BG2)
        row1.pack(fill="x", padx=10, pady=6)

        def lbl(p, t):
            return tk.Label(p, text=t, bg=BG2, fg=DIMTEXT, font=MONO, anchor="e")

        lbl(row1, "TARGET_PRODUCT :").grid(row=0, column=0, sticky="e", padx=(0, 4))
        self.ent_product = HackerEntry(row1, 20, "nginx-ui")
        self.ent_product.grid(row=0, column=1, padx=(0, 20))

        lbl(row1, "YEAR_RANGE :").grid(row=0, column=2, sticky="e", padx=(0, 4))
        self.ent_year = HackerEntry(row1, 11, "2024-2026")
        self.ent_year.grid(row=0, column=3, padx=(0, 20))
        tk.Label(row1, text="e.g. 2026 or 2024-2026",
                 bg=BG2, fg=DIMTEXT, font=("Courier New", 7)).grid(
                 row=1, column=3, sticky="w")

        lbl(row1, "VERSION :").grid(row=0, column=4, sticky="e", padx=(0, 4))
        self.ent_version = HackerEntry(row1, 10, "2.3.3")
        self.ent_version.grid(row=0, column=5, padx=(0, 20))

        lbl(row1, "START_QUERY :").grid(row=0, column=6, sticky="e", padx=(0, 4))
        self.ent_start = HackerEntry(row1, 4, "1")
        self.ent_start.grid(row=0, column=7, padx=(0, 20))

        self.var_vps = tk.BooleanVar(value=False)
        tk.Checkbutton(row1, text="[ HEADLESS ]",
                       variable=self.var_vps,
                       bg=BG2, fg=GREEN2, selectcolor=BG3,
                       activebackground=BG2, activeforeground=GREEN,
                       font=MONO).grid(row=0, column=8)

        row2 = tk.Frame(inp_outer, bg=BG2)
        row2.pack(fill="x", padx=10, pady=(0, 6))

        lbl(row2, "CHECKER_TIMEOUT(s) :").grid(row=0, column=0, sticky="e", padx=(0, 4))
        self.ent_timeout = HackerEntry(row2, 4, "20")
        self.ent_timeout.grid(row=0, column=1, padx=(0, 20))

        lbl(row2, "CHECKER_DELAY(s) :").grid(row=0, column=2, sticky="e", padx=(0, 4))
        self.ent_delay = HackerEntry(row2, 4, "1.5")
        self.ent_delay.grid(row=0, column=3, padx=(0, 20))

        self.var_skip = tk.BooleanVar(value=False)
        tk.Checkbutton(row2, text="[ SKIP PHASE-2 ]",
                       variable=self.var_skip,
                       bg=BG2, fg=GREEN2, selectcolor=BG3,
                       activebackground=BG2, activeforeground=GREEN,
                       font=MONO).grid(row=0, column=4, padx=(0, 20))

        row3 = tk.Frame(inp_outer, bg=BG2)
        row3.pack(fill="x", padx=10, pady=(0, 6))

        lbl(row3, "CVEDETAILS_URL :").grid(row=0, column=0, sticky="e", padx=(0, 4))
        self.ent_cvedetails_url = HackerEntry(row3, 72,
            "https://www.cvedetails.com/vulnerability-list/...")
        self.ent_cvedetails_url.grid(row=0, column=1, padx=(0, 10))

        tk.Label(inp_outer, text="└" + "─" * 88 + "┘",
                 font=MONO, bg=BG2, fg=DIM, anchor="w").pack(fill="x", padx=2)

        # ── COMMAND BUTTONS ──
        btn_frame = tk.Frame(self, bg=BG)
        btn_frame.pack(fill="x", padx=12, pady=6)

        tk.Label(btn_frame, text=">> ", font=MONO_BIG, bg=BG, fg=GREEN).pack(side="left")

        self.btn_start = HackerBtn(btn_frame, "[ ▶  EXECUTE HUNT ]",
                                   self._on_start, GREEN)
        self.btn_start.pack(side="left", padx=4)

        self.btn_stop = HackerBtn(btn_frame, "[ ■  ABORT ]",
                                  self._on_stop, RED)
        self.btn_stop.pack(side="left", padx=4)
        self.btn_stop.config(state="disabled")

        self.btn_check_only = HackerBtn(btn_frame, "[ ⟳  CHECKER ONLY ]",
                                        self._on_check_only, CYAN)
        self.btn_check_only.pack(side="left", padx=4)

        self.btn_cvedetails = HackerBtn(btn_frame, "[ 🔎  CVEDETAILS HUNT ]",
                                        self._on_cvedetails_hunt, AMBER)
        self.btn_cvedetails.pack(side="left", padx=4)

        self.btn_clear = HackerBtn(btn_frame, "[ CLR LOG ]",
                                   self._clear_log, DIMTEXT)
        self.btn_clear.pack(side="left", padx=4)

        # ── STATUS / PROGRESS ──
        stat_frame = tk.Frame(self, bg=BG)
        stat_frame.pack(fill="x", padx=12, pady=(2, 0))

        self.phase_lbl = tk.Label(stat_frame,
                                  text="[SYS ] STATUS :: IDLE",
                                  font=("Courier New", 9, "bold"),
                                  bg=BG, fg=GREEN, anchor="w")
        self.phase_lbl.pack(fill="x")

        pbar_row = tk.Frame(stat_frame, bg=BG)
        pbar_row.pack(fill="x", pady=2)

        tk.Label(pbar_row, text="PROGRESS:", font=MONO,
                 bg=BG, fg=DIMTEXT).pack(side="left")

        self.progress_var = tk.DoubleVar(value=0)
        style = ttk.Style()
        style.theme_use("clam")
        self._style_bar(style, GREEN)
        self.pbar = ttk.Progressbar(pbar_row, variable=self.progress_var,
                                    maximum=100,
                                    style="hk.Horizontal.TProgressbar",
                                    length=600)
        self.pbar.pack(side="left", fill="x", expand=True, padx=(6, 4))
        self.pct_lbl = tk.Label(pbar_row, text="  0.0%",
                                font=("Courier New", 9, "bold"),
                                bg=BG, fg=GREEN, width=7)
        self.pct_lbl.pack(side="left")

        self._sep()

        # ── NOTEBOOK ──
        nb_frame = tk.Frame(self, bg=BG)
        nb_frame.pack(fill="both", expand=True, padx=12, pady=(0, 10))

        style.configure("HK.TNotebook", background=BG, borderwidth=0,
                        tabmargins=[0, 0, 0, 0])
        style.configure("HK.TNotebook.Tab",
                        background=BG2, foreground=DIMTEXT,
                        font=("Courier New", 9, "bold"),
                        padding=[14, 4],
                        borderwidth=0)
        style.map("HK.TNotebook.Tab",
                  background=[("selected", BG3)],
                  foreground=[("selected", GREEN)])

        self.nb = ttk.Notebook(nb_frame, style="HK.TNotebook")
        self.nb.pack(fill="both", expand=True)

        # Tab 1: LOG
        tab_log = tk.Frame(self.nb, bg=BG)
        self.nb.add(tab_log, text="  [ TERMINAL LOG ]  ")

        self.log_box = scrolledtext.ScrolledText(
            tab_log, bg="#000000", fg=GREEN, font=MONO,
            relief="flat", bd=0, wrap="word", state="disabled",
            insertbackground=GREEN,
            selectbackground=DIM, selectforeground=GREEN)
        self.log_box.pack(fill="both", expand=True)

        self.log_box.tag_config("log",     foreground=FG)
        self.log_box.tag_config("json",    foreground="#00dd88")
        self.log_box.tag_config("err",     foreground=RED)
        self.log_box.tag_config("info",    foreground=CYAN)
        self.log_box.tag_config("checker", foreground=AMBER)
        self.log_box.tag_config("keep",    foreground=GREEN)
        self.log_box.tag_config("drop",    foreground=RED)
        self.log_box.tag_config("boot",    foreground=DIMTEXT)
        self.log_box.tag_config("banner",  foreground=GREEN2)
        # URLs dùng per-URL tag riêng (tạo động trong _log)

        # Tab 2: CVE RESULTS
        tab_res = tk.Frame(self.nb, bg=BG)
        self.nb.add(tab_res, text="  [ CVE DATABASE ]  ")

        top_r = tk.Frame(tab_res, bg=BG)
        top_r.pack(fill="x", padx=4, pady=4)

        self.result_count_lbl = tk.Label(top_r,
                                          text="[DB ] CVE RECORDS :: 0",
                                          font=("Courier New", 10, "bold"),
                                          bg=BG, fg=GREEN, anchor="w")
        self.result_count_lbl.pack(side="left", fill="x", expand=True)

        HackerBtn(top_r, "[ ↓ EXPORT JSON ]",
                  self._export_json, AMBER).pack(side="right", padx=4)

        # Treeview
        tree_f = tk.Frame(tab_res, bg=BG)
        tree_f.pack(fill="both", expand=True, padx=4)

        style.configure("HK.Treeview",
                        background="#000000", foreground=FG,
                        fieldbackground="#000000",
                        rowheight=22, font=MONO,
                        borderwidth=0)
        style.configure("HK.Treeview.Heading",
                        background=BG2, foreground=GREEN,
                        font=("Courier New", 9, "bold"),
                        relief="flat")
        style.map("HK.Treeview",
                  background=[("selected", DIM)],
                  foreground=[("selected", GREEN)])

        cols = ("RAW", "KEPT", "POC", "URL")
        self.tree = ttk.Treeview(tree_f, columns=cols,
                                 show="tree headings", style="HK.Treeview",
                                 selectmode="browse")
        # #0 = cột tree (hiện CVE ID ở parent, URL ở child)
        self.tree.heading("#0",   text="CVE IDENTIFIER / URL",  anchor="w")
        self.tree.heading("RAW",  text="RAW",   anchor="center")
        self.tree.heading("KEPT", text="KEPT",  anchor="center")
        self.tree.heading("POC",  text="POC",   anchor="center")
        self.tree.heading("URL",  text="",      anchor="w")      # ẩn, chỉ dùng data
        self.tree.column("#0",   width=900, anchor="w", stretch=True)
        self.tree.column("RAW",  width=55,  anchor="center", stretch=False)
        self.tree.column("KEPT", width=60,  anchor="center", stretch=False)
        self.tree.column("POC",  width=55,  anchor="center", stretch=False)
        self.tree.column("URL",  width=0,   stretch=False)       # ẩn, lưu URL gốc
        # Tags parent
        self.tree.tag_configure("cve_ok",  foreground=GREEN)
        self.tree.tag_configure("cve_poc", foreground=AMBER)
        self.tree.tag_configure("cve_zero",foreground=DIMTEXT)
        # Tags child URL
        self.tree.tag_configure("url_keep", foreground=CYAN)
        self.tree.tag_configure("url_poc",  foreground=AMBER)
        self.tree.tag_configure("url_raw",  foreground=DIMTEXT)

        vsb = ttk.Scrollbar(tree_f, orient="vertical",   command=self.tree.yview)
        hsb = ttk.Scrollbar(tree_f, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")
        tree_f.rowconfigure(0, weight=1)
        tree_f.columnconfigure(0, weight=1)

        # Click vào hàng URL con → mở browser
        self.tree.bind("<ButtonRelease-1>", self._on_tree_click)
        self.tree.bind("<Motion>",          self._on_tree_motion)

        # ── Tab 3: TELEGRAM ──
        tab_tg = tk.Frame(self.nb, bg=BG)
        self.nb.add(tab_tg, text="  [ TELEGRAM ]  ")
        self._build_tg_tab(tab_tg)

    # ── Telegram tab ───────────────────────────────────────────────────────────
    def _build_tg_tab(self, parent):
        TGBLUE = "#29b6f6"

        # Header
        tk.Label(parent,
                 text="┌─[ TELEGRAM C2 CHANNEL ]" + "─" * 60 + "┐",
                 font=MONO, bg=BG, fg=TGBLUE, anchor="w").pack(fill="x", padx=8, pady=(10,0))

        panel = tk.Frame(parent, bg=BG2,
                         highlightthickness=1, highlightbackground="#1a3a4a")
        panel.pack(fill="x", padx=8, pady=2)

        def lbl(p, t):
            return tk.Label(p, text=t, bg=BG2, fg=DIMTEXT, font=MONO)

        # Row 1: token + connect
        r1 = tk.Frame(panel, bg=BG2)
        r1.pack(fill="x", padx=12, pady=8)

        lbl(r1, "BOT_TOKEN :").grid(row=0, column=0, sticky="e", padx=(0,5))
        self.ent_tg_token = tk.Entry(r1, width=52,
                                     bg=BG3, fg=TGBLUE, insertbackground=TGBLUE,
                                     relief="flat", font=MONO, bd=3,
                                     highlightthickness=1,
                                     highlightbackground="#1a3a4a",
                                     highlightcolor=TGBLUE,
                                     show="•")
        self.ent_tg_token.grid(row=0, column=1, padx=(0,10))

        tk.Button(r1, text="👁", command=self._toggle_token_vis,
                  bg=BG3, fg=DIMTEXT, relief="flat", font=MONO,
                  cursor="hand2", bd=0).grid(row=0, column=2, padx=(0,16))

        lbl(r1, "DEFAULT_CHAT_ID :").grid(row=0, column=3, sticky="e", padx=(0,5))
        self.ent_tg_chat = tk.Entry(r1, width=18,
                                    bg=BG3, fg=TGBLUE, insertbackground=TGBLUE,
                                    relief="flat", font=MONO, bd=3,
                                    highlightthickness=1,
                                    highlightbackground="#1a3a4a",
                                    highlightcolor=TGBLUE)
        self.ent_tg_chat.grid(row=0, column=4, padx=(0,16))

        self.btn_tg_connect = tk.Button(
            r1, text="[ ⚡ CONNECT ]",
            command=self._on_tg_connect,
            bg=BG3, fg=TGBLUE,
            activebackground="#1a3a4a", activeforeground=TGBLUE,
            font=("Courier New", 9, "bold"),
            relief="flat", bd=0,
            highlightthickness=1, highlightbackground=TGBLUE,
            cursor="hand2", padx=10, pady=4)
        self.btn_tg_connect.grid(row=0, column=5, padx=(0,8))

        self.btn_tg_disconnect = tk.Button(
            r1, text="[ ✕ DISCONNECT ]",
            command=self._on_tg_disconnect,
            bg=BG3, fg=RED,
            activebackground="#3a1a1a", activeforeground=RED,
            font=("Courier New", 9, "bold"),
            relief="flat", bd=0,
            highlightthickness=1, highlightbackground=RED,
            cursor="hand2", padx=10, pady=4, state="disabled")
        self.btn_tg_disconnect.grid(row=0, column=6)

        # Row 2: proxy
        r2p = tk.Frame(panel, bg=BG2)
        r2p.pack(fill="x", padx=12, pady=(0,4))

        lbl(r2p, "PROXY (tuỳ chọn) :").grid(row=0, column=0, sticky="e", padx=(0,5))
        self.ent_tg_proxy = tk.Entry(r2p, width=40,
                                     bg=BG3, fg=AMBER, insertbackground=AMBER,
                                     relief="flat", font=MONO, bd=3,
                                     highlightthickness=1,
                                     highlightbackground="#1a3a4a",
                                     highlightcolor=AMBER)
        self.ent_tg_proxy.grid(row=0, column=1, padx=(0,8))
        tk.Label(r2p, text="http://host:port  hoặc  socks5://host:port",
                 bg=BG2, fg=DIMTEXT, font=("Courier New", 7)).grid(
                 row=0, column=2, sticky="w")

        tk.Button(r2p, text="[ ⟳ TEST ]",
                  command=self._on_tg_test,
                  bg=BG3, fg=AMBER,
                  activebackground="#3a2a00", activeforeground=AMBER,
                  font=("Courier New", 9, "bold"),
                  relief="flat", bd=0,
                  highlightthickness=1, highlightbackground=AMBER,
                  cursor="hand2", padx=8, pady=3).grid(row=0, column=3, padx=(16,0))

        # Row 3: status
        r2 = tk.Frame(panel, bg=BG2)
        r2.pack(fill="x", padx=12, pady=(0,8))

        lbl(r2, "STATUS :").pack(side="left", padx=(0,8))
        self.tg_status_lbl = tk.Label(r2,
                                       text="● OFFLINE",
                                       bg=BG2, fg=RED,
                                       font=("Courier New", 9, "bold"))
        self.tg_status_lbl.pack(side="left")

        self.tg_botname_lbl = tk.Label(r2, text="",
                                        bg=BG2, fg=DIMTEXT, font=MONO)
        self.tg_botname_lbl.pack(side="left", padx=(16,0))

        tk.Label(panel, text="└" + "─" * 88 + "┘",
                 font=MONO, bg=BG2, fg="#1a3a4a", anchor="w").pack(fill="x", padx=2)

        # Commands help
        help_frame = tk.Frame(parent, bg=BG)
        help_frame.pack(fill="x", padx=8, pady=(8,0))

        TGBLUE2 = "#1a3a4a"
        help_text = (
            "┌─[ COMMANDS ]────────────────────────────────────────────────────────────────┐\n"
            "│  /hunt <product> <year> <version>   — bắt đầu crawl + checker              │\n"
            "│  /status                            — trạng thái hiện tại                  │\n"
            "│  /stop                              — dừng crawl                            │\n"
            "│  /result                            — gửi kết quả hiện tại                 │\n"
            "└──────────────────────────────────────────────────────────────────────────────┘"
        )
        tk.Label(help_frame, text=help_text,
                 font=MONO, bg=BG, fg=DIMTEXT, justify="left",
                 anchor="w").pack(fill="x")

        # Telegram log
        tk.Label(parent, text="┌─[ TELEGRAM LOG ]" + "─" * 66 + "┐",
                 font=MONO, bg=BG, fg=TGBLUE, anchor="w").pack(fill="x", padx=8, pady=(10,0))

        self.tg_log = scrolledtext.ScrolledText(
            parent, bg="#000000", fg=TGBLUE, font=MONO,
            relief="flat", bd=0, height=14, state="disabled")
        self.tg_log.pack(fill="both", expand=True, padx=8, pady=(0,8))
        self.tg_log.tag_config("in",  foreground="#29b6f6")
        self.tg_log.tag_config("out", foreground="#66bb6a")
        self.tg_log.tag_config("err", foreground=RED)
        self.tg_log.tag_config("sys", foreground=DIMTEXT)

    # ── URL click handlers ────────────────────────────────────────────────────
    def _on_tree_click(self, event):
        """Click vào hàng URL con → mở URL đó trong browser."""
        row = self.tree.identify_row(event.y)
        if not row:
            return
        parent = self.tree.parent(row)
        if not parent:
            return   # hàng parent (CVE) → chỉ expand/collapse, không mở
        url = self.tree.set(row, "URL")
        if url.startswith("http"):
            webbrowser.open(url)
            self._log("info", f"[OPEN] {url}")

    def _on_tree_motion(self, event):
        """Đổi cursor khi hover hàng URL con."""
        row = self.tree.identify_row(event.y)
        is_child = bool(row and self.tree.parent(row))
        self.tree.config(cursor="hand2" if is_child else "")

    # ── Telegram actions ──────────────────────────────────────────────────────
    def _toggle_token_vis(self):
        cur = self.ent_tg_token.cget("show")
        self.ent_tg_token.config(show="" if cur == "•" else "•")

    def _on_tg_test(self):
        """Test kết nối đến api.telegram.org (có/không proxy) mà không cần token."""
        proxy = self.ent_tg_proxy.get().strip()
        self._tg_log("sys", f"[TEST] Kiểm tra kết nối... proxy={proxy or 'none'}")

        def _test():
            import urllib.request
            try:
                bot_tmp = TelegramBot("test", lambda *a: None, proxy)
                opener  = bot_tmp._make_opener()
                with opener.open("https://api.telegram.org", timeout=10) as r:
                    self._q.put(("tg_test_ok",
                        f"✅ api.telegram.org reachable (HTTP {r.status})"
                        + (f" via {proxy}" if proxy else " (direct)")))
            except Exception as e:
                self._q.put(("tg_test_fail", f"✗ {e}"))

        threading.Thread(target=_test, daemon=True).start()

    def _on_tg_connect(self):
        token = self.ent_tg_token.get().strip()
        if not token:
            self._tg_log("err", "[ERR] BOT_TOKEN trống.")
            return
        proxy = self.ent_tg_proxy.get().strip()
        self._tg_chat_id = self.ent_tg_chat.get().strip()
        self._tg_log("sys", f"[SYS] Đang kết nối... proxy={proxy or 'none'}")

        def _connect():
            bot = TelegramBot(token, self._on_tg_command, proxy,
                              log_cb=lambda msg: self._q.put(("tg_poll_log", msg)))
            ok, err = bot.start()
            if ok:
                name = bot.bot_name()
                self._tgbot = bot
                self._q.put(("tg_connected", name))
            else:
                self._q.put(("tg_error",
                    f"{err}\n"
                    f"[HINT] Nếu VPS bị block Telegram:\n"
                    f"  1. Dùng HTTP proxy: http://host:port\n"
                    f"  2. Dùng SOCKS5:     socks5://host:port\n"
                    f"  3. Bấm [⟳ TEST] để kiểm tra kết nối trước"))

        threading.Thread(target=_connect, daemon=True).start()

    def _on_tg_disconnect(self):
        if self._tgbot:
            self._tgbot.stop()
            self._tgbot = None
        self.tg_status_lbl.config(text="● OFFLINE", fg=RED)
        self.tg_botname_lbl.config(text="")
        self.btn_tg_connect.config(state="normal")
        self.btn_tg_disconnect.config(state="disabled")
        self._tg_log("sys", "[SYS] Đã ngắt kết nối.")

    def _on_tg_command(self, cmd: str, args: list, chat_id: int, user: str):
        """Callback từ TelegramBot thread → đẩy vào queue để xử lý ở main thread."""
        self._q.put(("tg_cmd", {
            "cmd": cmd, "args": args,
            "chat_id": chat_id, "user": user,
        }))

    def _handle_tg_cmd(self, data: dict):
        """Xử lý lệnh Telegram trong main thread."""
        cmd     = data["cmd"]
        args    = data["args"]
        chat_id = data["chat_id"]
        user    = data["user"]

        # Lưu chat_id nếu chưa có default
        if not self._tg_chat_id:
            self._tg_chat_id = str(chat_id)

        self._tg_log("in", f"[IN ] @{user} ({chat_id}): {cmd} {' '.join(args)}")

        if cmd in ("/start", "/help"):
            self._tg_send(chat_id,
                "🤖 <b>CVE Hunter Bot</b>\n\n"
                "/hunt &lt;product&gt; &lt;year&gt; &lt;version&gt; — bắt đầu hunt\n"
                "/status — trạng thái hiện tại\n"
                "/stop   — dừng hunt\n"
                "/result — gửi kết quả\n\n"
                "Ví dụ: <code>/hunt nginx-ui 2024-2026 2.3.3</code>")

        elif cmd == "/hunt":
            if len(args) < 3:
                self._tg_send(chat_id,
                    "⚠️ Usage:\n"
                    "<code>/hunt &lt;product&gt; &lt;year_or_range&gt; &lt;version&gt;</code>\n"
                    "Ví dụ: /hunt nginx-ui 2024-2026 2.3.3")
                return
            product, year_raw, version = args[0], args[1], args[2]
            years = _parse_year_range(year_raw)
            if not years:
                self._tg_send(chat_id,
                    f"⚠️ YEAR_RANGE không hợp lệ: <code>{year_raw}</code>\n"
                    "Dùng: 2026 hoặc 2024-2026")
                return
            if self._running:
                self._tg_send(chat_id, "⏳ Đang chạy rồi. Dùng /stop trước.")
                return
            yr_str = years[0] if len(years) == 1 else f"{years[0]}-{years[-1]}"
            self.ent_product.delete(0, "end"); self.ent_product.insert(0, product)
            self.ent_year.delete(0, "end");    self.ent_year.insert(0, yr_str)
            self.ent_version.delete(0, "end"); self.ent_version.insert(0, version)
            self._tg_send(chat_id,
                f"🚀 <b>Hunt started</b>\n"
                f"Target: <code>{product}</code> | Years: <code>{yr_str}</code> | Ver: <code>{version}</code>")
            self._on_start()

        elif cmd == "/status":
            if self._running:
                phase   = "Phase 1 — Crawl" if self._phase == 1 else "Phase 2 — Checker"
                product = self.ent_product.get().strip()
                year    = self.ent_year.get().strip()
                version = self.ent_version.get().strip()
                cve_cnt = len(self._all_cve)
                kept    = sum(1 for d in self._all_cve.values() if d.get("kept_links"))
                self._tg_send(chat_id,
                    f"⚙️ <b>Đang chạy</b>: {phase}\n"
                    f"Target: <code>{product} {version}</code> | Year: <code>{year}</code>\n"
                    f"CVE tìm thấy: <b>{cve_cnt}</b> | Verified: <b>{kept}</b>")
            elif self._all_cve:
                self._tg_send(chat_id, self._build_summary_msg())
            else:
                self._tg_send(chat_id, "ℹ️ Chưa có hunt nào. Dùng /hunt để bắt đầu.")

        elif cmd == "/stop":
            if self._running:
                self._on_stop()
                self._tg_send(chat_id, "🛑 Stop signal sent.")
            else:
                self._tg_send(chat_id, "ℹ️ Nothing running.")

        elif cmd == "/result":
            self._tg_send_results(chat_id)

        else:
            self._tg_send(chat_id,
                "❓ Unknown command.\n"
                "/hunt &lt;product&gt; &lt;year&gt; &lt;version&gt;\n"
                "/status | /stop | /result")

    def _tg_send(self, chat_id, text: str):
        """Gửi tin và log."""
        if not self._tgbot:
            self._tg_log("err", "[OUT] _tgbot=None, bỏ qua send")
            return
        chat_id = chat_id or self._tg_chat_id
        if not chat_id:
            self._tg_log("err", "[OUT] chat_id trống, không gửi được")
            return
        ok = self._tgbot.send(chat_id, text)
        short = text.replace("\n", " ")[:80]
        status = "OK" if ok else f"FAIL({self._tgbot._last_error})"
        self._tg_log("out", f"[OUT] → {chat_id}: {short} [{status}]")

    def _tg_send_results(self, chat_id=None):
        """Gửi 1 tin tổng hợp kết quả hunt (không liệt kê link)."""
        if not self._tgbot:
            return
        chat_id = chat_id or self._tg_chat_id
        if not chat_id:
            return
        self._tg_send(chat_id, self._build_summary_msg())

    def _build_summary_msg(self) -> str:
        product = self.ent_product.get().strip()
        year    = self.ent_year.get().strip()
        version = self.ent_version.get().strip()
        cves       = self._all_cve
        verified   = [k for k, v in cves.items() if v.get("kept_links")]
        poc_cves   = [k for k, v in cves.items() if v.get("poc_links")]
        unverified = [k for k in cves if k not in verified]
        lines = [
            f"✅ <b>Hunt complete</b>",
            f"Target: <code>{product} {version}</code> | Year: <code>{year}</code>",
            f"",
            f"CVE tìm thấy  : <b>{len(cves)}</b>",
            f"Verified       : <b>{len(verified)}</b>",
            f"Có PoC         : <b>{len(poc_cves)}</b>",
        ]
        if verified:
            lines.append(f"\n🛡 Verified CVE:\n" +
                "\n".join(f"  • <code>{k}</code>" +
                    (" ⚡" if cves[k].get("poc_links") else "")
                    for k in sorted(verified)))
        if unverified:
            lines.append(f"\n⚠️ Không verify được:\n" +
                ", ".join(f"<code>{k}</code>" for k in sorted(unverified)[:10]))
        return "\n".join(lines)

    def _tg_log(self, tag: str, text: str):
        self.tg_log.config(state="normal")
        self.tg_log.insert("end", text + "\n", tag)
        self.tg_log.see("end")
        self.tg_log.config(state="disabled")

    def _sep(self):
        tk.Label(self, text="─" * 174,
                 font=("Courier New", 5), bg=BG, fg=DIM).pack(fill="x", padx=8)

    def _style_bar(self, style, color):
        style.configure("hk.Horizontal.TProgressbar",
                        troughcolor=BG3, background=color,
                        bordercolor=BG, lightcolor=color, darkcolor=color)

    # ── Boot animation ─────────────────────────────────────────────────────────
    def _boot_sequence(self):
        self._log("banner", "[ CVE-HUNTER ] Darknet Recon Terminal  v2.0")
        self._log("boot", "─" * 88)
        delay = 0
        for line in BOOT_LINES:
            self.after(delay, lambda l=line: self._log("boot", l))
            delay += 180

    def _blink_cursor(self):
        self._blink_on = not self._blink_on
        self.cursor_lbl.config(fg=GREEN if self._blink_on else BG)
        self.after(530, self._blink_cursor)

    # ── Actions ────────────────────────────────────────────────────────────────
    def _get_inputs(self):
        """Đọc và validate form. Trả về (product, years, version) hoặc raise ValueError."""
        product = self.ent_product.get().strip()
        year_raw = self.ent_year.get().strip()
        version = self.ent_version.get().strip()
        if not product or not year_raw or not version:
            raise ValueError("TARGET_PRODUCT / YEAR_RANGE / VERSION required.")
        years = _parse_year_range(year_raw)
        if not years:
            raise ValueError(
                f"YEAR_RANGE không hợp lệ: '{year_raw}'\n"
                "Dùng định dạng: 2026  hoặc  2024-2026")
        return product, years, version

    def _on_start(self):
        try:
            product, years, version = self._get_inputs()
        except ValueError as e:
            messagebox.showwarning("INPUT ERROR", str(e)); return
        try:
            start_from = int(self.ent_start.get().strip() or "1")
        except ValueError:
            start_from = 1

        self._all_cve.clear()
        self._update_tree()
        self._set_phase(1)
        self._running = True
        self.btn_start.config(state="disabled")
        self.btn_check_only.config(state="disabled")
        self.btn_stop.config(state="normal")
        yr_str = years[0] if len(years) == 1 else f"{years[0]}-{years[-1]}"
        self._log("info",
            f"\n[EXEC] LAUNCHING PHASE-1 :: target={product} years={yr_str} ver={version}")

        t = threading.Thread(target=self._run_crawl,
                             args=(product, years, version, start_from,
                                   self.var_vps.get()), daemon=True)
        t.start()
        self._thread = t

    def _on_check_only(self):
        if not self._all_cve:
            messagebox.showinfo("NO DATA", "Run Phase-1 crawl first."); return
        try:
            product, years, version = self._get_inputs()
        except ValueError as e:
            messagebox.showwarning("INPUT ERROR", str(e)); return
        self._set_phase(2)
        self._running = True
        self.btn_start.config(state="disabled")
        self.btn_check_only.config(state="disabled")
        self.btn_stop.config(state="normal")
        import copy
        snap = copy.deepcopy(self._all_cve)
        t = threading.Thread(target=self._run_checker,
                             args=(product, years, version, snap), daemon=True)
        t.start()
        self._thread = t

    def _on_cvedetails_hunt(self):
        url = self.ent_cvedetails_url.get().strip()
        if not url.startswith("https://www.cvedetails.com"):
            messagebox.showwarning("URL ERROR",
                "Phải nhập URL từ www.cvedetails.com\n"
                "Ví dụ: https://www.cvedetails.com/vulnerability-list/...")
            return
        if self._running:
            messagebox.showwarning("BUSY", "Đang chạy rồi. Dùng ABORT trước.")
            return
        self._all_cve.clear()
        self._update_tree()
        self._set_phase(1)
        self._running = True
        self.btn_start.config(state="disabled")
        self.btn_check_only.config(state="disabled")
        self.btn_cvedetails.config(state="disabled")
        self.btn_stop.config(state="normal")
        self._log("info", f"\n[CVD ] CVEDETAILS HUNT :: {url}")
        t = threading.Thread(target=self._run_cvedetails_hunt, args=(url,), daemon=True)
        t.start()
        self._thread = t

    def _run_cvedetails_hunt(self, list_url: str):
        from bs4 import BeautifulSoup
        import re as _re

        try:
            delay_s = float(self.ent_delay.get().strip() or "2.0")
        except ValueError:
            delay_s = 2.0

        CVE_RE = _re.compile(r'CVE-\d{4}-\d{4,7}', _re.IGNORECASE)

        def _wait_cf(page, timeout=20000):
            try:
                page.wait_for_function(
                    "!document.title.toLowerCase().includes('security') "
                    "&& !document.title.toLowerCase().includes('verification') "
                    "&& document.readyState === 'complete'",
                    timeout=timeout)
            except Exception:
                pass
            try:
                page.mouse.move(400 + random.randint(0, 40),
                                300 + random.randint(0, 30))
                page.mouse.wheel(0, random.randint(80, 250))
            except Exception:
                pass
            time.sleep(1.5 + random.uniform(0, 0.8))

        def _extract_refs_from_cve_page(html: str) -> tuple[list, list]:
            """Trả về (ref_links, poc_links) từ trang /cve/CVE-xxx/"""
            soup = BeautifulSoup(html, "html.parser")
            refs, pocs = [], []
            POC_KW = {"poc", "exploit", "proof-of-concept", "github.com"}
            # references table có id="cverefstable" hoặc class chứa "ref"
            for tag in soup.select("#cverefstable a[href], .cve-ref a[href], "
                                   "table a[href]"):
                href = tag.get("href", "").strip()
                if not href.startswith("http") or "cvedetails.com" in href:
                    continue
                if href not in refs:
                    refs.append(href)
                if any(k in href.lower() for k in POC_KW):
                    if href not in pocs:
                        pocs.append(href)
            # fallback nếu không tìm được gì qua selector
            if not refs:
                for tag in soup.find_all("a", href=True):
                    href = tag["href"].strip()
                    if (href.startswith("http")
                            and "cvedetails.com" not in href
                            and "cloudflare" not in href):
                        if href not in refs:
                            refs.append(href)
            return refs, pocs

        if not store.init_browser():
            self._q.put(("err", "[ERR ] Browser init failed."))
            self._q.put(("done", None))
            return

        try:
            # ── Bước 1: lấy danh sách CVE từ trang list ──────────────────────
            self._q.put(("info", f"[CVD ] Đang tải trang danh sách..."))
            store._PAGE.goto(list_url, wait_until="domcontentloaded", timeout=30000)
            _wait_cf(store._PAGE)

            html = store._PAGE.content()
            if "security verification" in html.lower():
                self._q.put(("err", "[ERR ] Cloudflare block — thử bỏ HEADLESS mode"))
                self._q.put(("done", None))
                return

            soup = BeautifulSoup(html, "html.parser")
            # Tìm tất cả link CVE trong trang
            cve_ids = []
            for tag in soup.find_all("a", href=True):
                href = tag["href"]
                m = CVE_RE.search(href + " " + tag.get_text())
                if m:
                    cid = m.group(0).upper()
                    if cid not in cve_ids:
                        cve_ids.append(cid)

            if not cve_ids:
                self._q.put(("err", "[ERR ] Không tìm thấy CVE nào trên trang này"))
                self._q.put(("done", None))
                return

            self._q.put(("info",
                f"[CVD ] Tìm thấy {len(cve_ids)} CVE: "
                + ", ".join(cve_ids[:5])
                + (f" ... +{len(cve_ids)-5}" if len(cve_ids) > 5 else "")))
            self._q.put(("p1_prog", (0, len(cve_ids))))

            # ── Bước 2: fetch từng CVE detail page ───────────────────────────
            self._q.put(("set_phase", 2))
            for idx, cid in enumerate(cve_ids, 1):
                if not self._running:
                    break
                self._q.put(("p2_prog", (idx, len(cve_ids))))
                self._q.put(("checker", f"[CVD ] [{idx:03d}/{len(cve_ids)}] {cid}"))

                # Khởi tạo entry ngay để hiện lên tree
                self._q.put(("cve_raw", {
                    "cve_id": cid, "links": [], "poc_links": []}))

                cve_url = f"https://www.cvedetails.com/cve/{cid}/"
                try:
                    store._PAGE.goto(cve_url, wait_until="domcontentloaded",
                                     timeout=20000)
                    _wait_cf(store._PAGE)
                    cve_html = store._PAGE.content()
                except Exception as e:
                    self._q.put(("drop", f"         ✗ Load failed: {e}"))
                    self._q.put(("check_result", {
                        "cve_id": cid, "passed": True,  # giữ lại dù không lấy được link
                        "links": [], "poc_links": []}))
                    time.sleep(delay_s)
                    continue

                if "security verification" in cve_html.lower():
                    self._q.put(("drop", f"         ✗ Cloudflare block"))
                    self._q.put(("check_result", {
                        "cve_id": cid, "passed": True,
                        "links": [], "poc_links": []}))
                    time.sleep(delay_s * 2)
                    continue

                refs, pocs = _extract_refs_from_cve_page(cve_html)
                self._q.put(("keep",
                    f"         ✅ {len(refs)} refs"
                    + (f" | {len(pocs)} PoC" if pocs else "")))
                self._q.put(("check_result", {
                    "cve_id": cid, "passed": True,
                    "links": refs, "poc_links": pocs,
                }))
                time.sleep(delay_s)

        except Exception as exc:
            self._q.put(("err", f"[EXC ] {exc}"))
        finally:
            store.close_browser()

        self._q.put(("info", f"\n[CVD ] COMPLETE :: {len(self._all_cve)} CVE processed"))
        self._q.put(("p2_prog", (len(cve_ids) if 'cve_ids' in dir() else 0,
                                  len(cve_ids) if 'cve_ids' in dir() else 0)))
        self._q.put(("done", None))

    def _on_stop(self):
        self._running = False
        self._log("err", "[ABORT] Kill signal sent — stopping after current task...")
        self.btn_stop.config(state="disabled")

    def _clear_log(self):
        self.log_box.config(state="normal")
        self.log_box.delete("1.0", "end")
        self.log_box.config(state="disabled")

    # ── Phase 1: Crawl ─────────────────────────────────────────────────────────
    def _run_crawl(self, product, years: list[str], version, start_from, is_vps):
        yr_str = years[0] if len(years) == 1 else f"{years[0]}-{years[-1]}"

        store.TARGET_PRODUCT = product
        store.TARGET_YEAR    = yr_str
        store.TARGET_VERSION = version
        store.REQUIRED_TERMS = [product, version] + years
        # Regex match CVE bất kỳ năm trong khoảng
        store.CVE_RE_YEAR = re.compile(
            r'CVE-(?:' + '|'.join(re.escape(y) for y in years) + r')-\d{4,7}')
        # Build queries cho mỗi năm rồi gộp, dedup giữ thứ tự
        all_q: list[str] = []
        for y in years:
            all_q.extend(store.build_queries(product, y, version))
        store.QUERIES = list(dict.fromkeys(all_q))
        sys.argv = ["store.py", product, yr_str, version] + (["--vps"] if is_vps else [])

        old_err, old_out = sys.stderr, sys.stdout
        sys.stderr = RedirectStream(self._q, "log")
        sys.stdout = RedirectStream(self._q, "json")

        all_cve: dict[str, dict] = {}

        try:
            if not store.init_browser():
                self._q.put(("err", "[ERR ] Browser init failed.")); return

            total, retries, i = len(store.QUERIES), 0, start_from

            while i <= total and self._running:
                query = store.QUERIES[i - 1]
                self._q.put(("log", f"[P1  ] [{i:02d}/{total}] {query}"))
                self._q.put(("p1_prog", (i, total)))

                result = store.fetch_query(query)

                if "error" in result:
                    retries += 1
                    self._q.put(("err", f"[ERR ] Query {i} failed ({retries}/{store.MAX_RETRIES})"))
                    if retries > store.MAX_RETRIES:
                        self._q.put(("err", "[CRIT] Max retries exceeded. Aborting Phase-1.")); break
                    store.close_browser()
                    time.sleep(random.uniform(5, 10))
                    if not store.init_browser(): break
                    continue

                retries = 0
                for c in result.get("cve_list", []):
                    cid = c["cve_id"]
                    if cid not in all_cve:
                        all_cve[cid] = {"links": set(), "poc_links": set(), "kept_links": []}
                    all_cve[cid]["links"].update(c["links"])
                    all_cve[cid]["poc_links"].update(c.get("poc_links", []))
                    self._q.put(("cve_raw", {
                        "cve_id":    cid,
                        "links":     list(all_cve[cid]["links"]),
                        "poc_links": list(all_cve[cid]["poc_links"]),
                        "kept_links": [],
                    }))
                i += 1

            safe = product.replace(" ", "_").replace("/", "-")
            raw_file = os.path.join(_SCRIPT_DIR, f"{safe}_{yr_str}_{version}_raw.json")
            with open(raw_file, "w", encoding="utf-8") as f:
                json.dump({
                    "phase": "crawl_complete", "years": years,
                    "unique_cve": len(all_cve),
                    "cve_list": [{"cve_id": k, "links": list(v["links"]),
                                  "poc_links": list(v["poc_links"])}
                                 for k, v in sorted(all_cve.items())],
                }, f, ensure_ascii=False, indent=2)

            total_links = sum(len(v["links"]) for v in all_cve.values())
            self._q.put(("info",
                f"\n[P1  ] COMPLETE :: {len(all_cve)} CVE found | "
                f"{total_links} raw links | saved → {raw_file}"))
            self._q.put(("p1_prog", (total, total)))

        except Exception as exc:
            self._q.put(("err", f"[EXC ] Phase-1 exception: {exc}"))
        finally:
            store.close_browser()
            sys.stderr = old_err
            sys.stdout = old_out

        if self._running and not self.var_skip.get() and all_cve:
            snap = {k: {"links": list(v["links"]), "poc_links": list(v["poc_links"]),
                        "kept_links": []} for k, v in all_cve.items()}
            self._q.put(("start_p2", (product, years, version, snap)))
        else:
            self._q.put(("done", None))

    # ── Phase 2: CVEDetails Checker (Playwright) ──────────────────────────────
    def _run_checker(self, product, years: list[str], version, cve_data: dict):
        from bs4 import BeautifulSoup

        try:
            delay_s = float(self.ent_delay.get().strip() or "2.0")
        except ValueError:
            delay_s = 2.0

        kw_product = product.lower()
        kw_version = version.lower()
        total = len(cve_data)

        self._q.put(("info",
            f"\n[P2  ] CVEDETAILS CHECKER :: {total} CVEs"
            f"\n[P2  ] PRODUCT  :: [{kw_product}]"
            f"\n[P2  ] VERSION  :: [{kw_version}]"
            f"\n[P2  ] " + "─" * 60))

        def _extract_refs(soup) -> list[str]:
            refs = []
            # Selector chính xác cho references table trên cvedetails
            for tag in soup.select("table#cverefstable a[href], div.cve-ref a[href]"):
                href = tag.get("href", "").strip()
                if href.startswith("http") and "cvedetails.com" not in href:
                    if href not in refs:
                        refs.append(href)
            # fallback rộng hơn
            if not refs:
                for tag in soup.find_all("a", href=True):
                    href = tag["href"].strip()
                    if (href.startswith("http")
                            and "cvedetails.com" not in href
                            and "cloudflare" not in href):
                        if href not in refs:
                            refs.append(href)
            return refs

        def _wait_for_content(page, timeout_ms=20000):
            """Chờ Cloudflare verification xong rồi simulate human behavior."""
            # Chờ title thoát khỏi Cloudflare screen
            try:
                page.wait_for_function(
                    "!document.title.toLowerCase().includes('security') "
                    "&& !document.title.toLowerCase().includes('verification') "
                    "&& document.readyState === 'complete'",
                    timeout=timeout_ms)
            except Exception:
                pass
            # Simulate mouse movement để qua bot check
            try:
                page.mouse.move(400, 300)
                time.sleep(0.3)
                page.mouse.move(420 + random.randint(0, 30),
                                310 + random.randint(0, 20))
                page.mouse.wheel(0, random.randint(100, 300))
            except Exception:
                pass
            time.sleep(1.5 + random.uniform(0, 1))

        if not store.init_browser():
            self._q.put(("err", "[ERR ] Browser init failed for Phase-2."))
            self._q.put(("done", None))
            return

        passed_count = 0
        try:
            for idx, (cid, data) in enumerate(sorted(cve_data.items()), 1):
                if not self._running:
                    break
                self._q.put(("p2_prog", (idx, total)))
                self._q.put(("checker", f"[P2  ] [{idx:03d}/{total}] {cid}"))

                url = f"https://www.cvedetails.com/cve/{cid}/"
                try:
                    store._PAGE.goto(url, wait_until="domcontentloaded", timeout=20000)
                    _wait_for_content(store._PAGE)
                    html = store._PAGE.content()
                except Exception as e:
                    self._q.put(("drop", f"         ✗ Load failed: {e}"))
                    self._q.put(("check_result", {
                        "cve_id": cid, "passed": False,
                        "links": [], "poc_links": data.get("poc_links", [])}))
                    time.sleep(delay_s)
                    continue

                content_lc = html.lower()
                # Bỏ qua nếu vẫn còn ở trang Cloudflare verification
                if "security verification" in content_lc or "cf-browser-verification" in content_lc:
                    self._q.put(("drop", f"         ✗ Cloudflare block — skip"))
                    self._q.put(("check_result", {
                        "cve_id": cid, "passed": False,
                        "links": [], "poc_links": data.get("poc_links", [])}))
                    time.sleep(delay_s * 2)
                    continue

                prod_ok = kw_product in content_lc
                ver_ok  = kw_version in content_lc

                if not (prod_ok and ver_ok):
                    self._q.put(("drop",
                        f"         ✗ NO MATCH "
                        f"(product={'✓' if prod_ok else '✗'} "
                        f"version={'✓' if ver_ok else '✗'})"))
                    self._q.put(("check_result", {
                        "cve_id": cid, "passed": False,
                        "links": [], "poc_links": data.get("poc_links", [])}))
                    time.sleep(delay_s)
                    continue

                soup      = BeautifulSoup(html, "html.parser")
                ref_links = _extract_refs(soup)
                poc       = data.get("poc_links", [])
                passed_count += 1
                self._q.put(("keep",
                    f"         ✅ MATCH — {len(ref_links)} ref links"))
                self._q.put(("check_result", {
                    "cve_id": cid, "passed": True,
                    "links": ref_links, "poc_links": poc,
                }))
                time.sleep(delay_s)

        except Exception as exc:
            self._q.put(("err", f"[EXC ] Phase-2: {exc}"))
        finally:
            store.close_browser()

        self._q.put(("info",
            f"\n[P2  ] COMPLETE :: {passed_count}/{total} CVE passed filter"))
        self._q.put(("p2_prog", (total, total)))
        self._q.put(("done", None))

    # ── Queue polling ──────────────────────────────────────────────────────────
    def _poll_queue(self):
        try:
            while True:
                tag, data = self._q.get_nowait()

                if tag == "done":
                    self._running = False
                    self.btn_start.config(state="normal")
                    self.btn_check_only.config(state="normal")
                    self.btn_cvedetails.config(state="normal")
                    self.btn_stop.config(state="disabled")
                    self.phase_lbl.config(
                        text="[SYS ] STATUS :: MISSION COMPLETE ✅", fg=GREEN)
                    out_file = self._save_final()
                    # Gửi summary + file JSON về Telegram khi xong
                    if self._tgbot and self._tg_chat_id:
                        def _send_done(path=out_file, cid=self._tg_chat_id):
                            self._tg_send_results(cid)
                            if path:
                                cves   = self._all_cve
                                kept   = sum(1 for d in cves.values() if d.get("kept_links"))
                                caption = (
                                    f"📎 <b>Kết quả đầy đủ</b>\n"
                                    f"CVE: <b>{len(cves)}</b> | Verified: <b>{kept}</b>"
                                )
                                ok = self._tgbot.send_document(cid, path, caption)
                                self._tg_log("out",
                                    f"[FILE] → {os.path.basename(path)} "
                                    f"[{'OK' if ok else 'FAIL'}]")
                        threading.Thread(target=_send_done, daemon=True).start()

                elif tag == "tg_connected":
                    name = data
                    self.tg_status_lbl.config(text="● ONLINE", fg=GREEN)
                    self.tg_botname_lbl.config(text=f"  {name}")
                    self.btn_tg_connect.config(state="disabled")
                    self.btn_tg_disconnect.config(state="normal")
                    self._tg_log("sys",
                        f"[SYS] Connected as {name}\n"
                        f"[SYS] Default chat: {self._tg_chat_id or '(chưa đặt — dùng /hunt để tự học)'}")

                elif tag == "tg_error":
                    self._tg_log("err", f"[ERR] {data}")
                    self.tg_status_lbl.config(text="● ERROR", fg=RED)

                elif tag == "tg_test_ok":
                    self._tg_log("out", f"[TEST] {data}")

                elif tag == "tg_test_fail":
                    hint = (
                        "[TEST] → SSL inspection/MITM trên mạng (đã tự bypass).\n"
                        "[TEST] → Thử lại hoặc dùng proxy nếu vẫn lỗi."
                        if "CERTIFICATE" in str(data) or "SSL" in str(data)
                        else "[TEST] → VPS bị chặn Telegram. Cần proxy."
                    )
                    self._tg_log("err", f"[TEST] FAILED: {data}\n{hint}")

                elif tag == "tg_poll_log":
                    self._tg_log("sys", data)

                elif tag == "tg_cmd":
                    self._handle_tg_cmd(data)

                elif tag == "set_phase":
                    self._set_phase(data)

                elif tag == "start_p2":
                    product, years, version, snap = data
                    self._set_phase(2)
                    t = threading.Thread(target=self._run_checker,
                                         args=(product, years, version, snap),
                                         daemon=True)
                    t.start()
                    self._thread = t

                elif tag == "p1_prog":
                    cur, tot = data
                    self._set_progress(cur, tot)
                    self.phase_lbl.config(
                        text=f"[P1  ] CRAWL :: [{cur:02d}/{tot}] queries executed",
                        fg=GREEN)

                elif tag == "p2_prog":
                    cur, tot = data
                    self._set_progress(cur, tot)
                    self.phase_lbl.config(
                        text=f"[P2  ] CHECKER :: [{cur:04d}/{tot}] links probed",
                        fg=AMBER)

                elif tag == "cve_raw":
                    cid = data["cve_id"]
                    self._all_cve[cid] = {
                        "links":      data["links"],
                        "poc_links":  data["poc_links"],
                        "kept_links": [],
                    }
                    self._update_tree_row(cid)
                    total = len(self._all_cve)
                    self.result_count_lbl.config(
                        text=f"[DB ] CVE RECORDS :: {total}")

                elif tag == "check_result":
                    cid    = data["cve_id"]
                    passed = data["passed"]
                    if cid in self._all_cve:
                        if passed:
                            self._all_cve[cid]["kept_links"] = data["links"]
                            self._all_cve[cid]["poc_links"]  = data["poc_links"]
                        else:
                            self._all_cve[cid]["kept_links"] = []
                        self._update_tree_row(cid)

                else:
                    self._log(tag, data)

        except queue.Empty:
            pass
        self.after(100, self._poll_queue)

    # ── Helpers ────────────────────────────────────────────────────────────────
    def _set_phase(self, phase: int):
        self._phase = phase
        color = GREEN if phase == 1 else AMBER
        style = ttk.Style()
        self._style_bar(style, color)
        self.pct_lbl.config(fg=color)

    def _set_progress(self, cur, tot):
        pct = (cur / tot * 100) if tot else 0
        self.progress_var.set(pct)
        self.pct_lbl.config(text=f"{pct:5.1f}%")

    def _log(self, tag: str, text):
        self.log_box.config(state="normal")
        content = str(text)

        # Đặt mark TRƯỚC khi insert, gravity="left" → mark không bị đẩy theo text mới
        mark = f"_m{self._url_id}"
        self.log_box.mark_set(mark, "end")
        self.log_box.mark_gravity(mark, "left")

        self.log_box.insert("end", content + "\n", tag)

        # Tạo tag riêng cho từng URL với binding riêng → click đúng URL
        for m in URL_RE.finditer(content):
            url = m.group()
            uid = f"_u{self._url_id}"
            self._url_id += 1
            s = f"{mark}+{m.start()}c"
            e = f"{mark}+{m.end()}c"
            self.log_box.tag_add(uid, s, e)
            self.log_box.tag_config(uid, foreground=CYAN, underline=True,
                                    font=("Courier New", 9))
            self.log_box.tag_bind(uid, "<Button-1>",
                                  lambda ev, u=url: webbrowser.open(u))
            self.log_box.tag_bind(uid, "<Enter>",
                                  lambda ev: self.log_box.config(cursor="hand2"))
            self.log_box.tag_bind(uid, "<Leave>",
                                  lambda ev: self.log_box.config(cursor=""))

        self.log_box.mark_unset(mark)   # dọn mark sau khi dùng
        self.log_box.see("end")
        self.log_box.config(state="disabled")

    def _update_tree_row(self, cid: str):
        data     = self._all_cve[cid]
        raw_cnt  = len(data.get("links", []))
        kept     = data.get("kept_links", [])
        kept_cnt = len(kept)
        has_poc  = bool(data.get("poc_links"))
        poc_str  = "⚡" if has_poc else "—"
        p_tag    = ("cve_poc" if has_poc and kept_cnt > 0
                    else "cve_ok" if kept_cnt > 0 else "cve_zero")

        # ── Tạo hoặc cập nhật hàng parent ──
        piid = self._tree_parents.get(cid)
        if piid is None:
            piid = self.tree.insert(
                "", "end", iid=cid,
                text=f" {cid}",
                values=(raw_cnt, kept_cnt or "–", poc_str, ""),
                open=True, tags=(p_tag,))
            self._tree_parents[cid] = piid
        else:
            self.tree.item(piid,
                           text=f" {cid}",
                           values=(raw_cnt, kept_cnt or "–", poc_str, ""),
                           tags=(p_tag,))
            # Hapus child lama
            for ch in self.tree.get_children(piid):
                self.tree.delete(ch)

        # ── Thêm child row cho từng URL ──
        poc_set  = set(data.get("poc_links", []))
        url_list = kept if kept else data.get("links", [])
        for url in url_list:
            is_poc  = url in poc_set
            is_kept = bool(kept)
            u_tag   = "url_poc" if is_poc else ("url_keep" if is_kept else "url_raw")
            prefix  = "  ⚡ " if is_poc else "  └─ "
            self.tree.insert(piid, "end",
                             text=f"{prefix}{url}",
                             values=("", "", "", url),
                             tags=(u_tag,))

    def _update_tree(self):
        for iid in self.tree.get_children():
            self.tree.delete(iid)
        self._tree_parents.clear()
        for cid in sorted(self._all_cve):
            self._update_tree_row(cid)

    def _build_output(self) -> dict:
        """Tạo dict kết quả để xuất file."""
        product  = self.ent_product.get().strip()
        yr_raw   = self.ent_year.get().strip()
        years    = _parse_year_range(yr_raw) or [yr_raw]
        version  = self.ent_version.get().strip()
        cve_list = {}
        for k, d in sorted(self._all_cve.items()):
            cve_list[k] = {
                "links": d.get("kept_links") or d.get("links", []),
                "poc":   d.get("poc_links", []),
            }
        return {
            "product":    product,
            "year":       yr_raw,
            "version":    version,
            "unique_cve": len(self._all_cve),
            "cve_list":   cve_list,
        }

    def _save_final(self) -> str | None:
        """Tự động lưu vào thư mục script. Trả về đường dẫn file hoặc None."""
        if not self._all_cve:
            return None
        product = self.ent_product.get().strip()
        yr_raw  = self.ent_year.get().strip()
        version = self.ent_version.get().strip()
        safe     = product.replace(" ", "_").replace("/", "-")
        yr_safe  = yr_raw.replace("-", "_")
        out_file = os.path.join(_SCRIPT_DIR, f"{safe}_{yr_safe}_{version}_final.json")
        try:
            with open(out_file, "w", encoding="utf-8") as f:
                json.dump(self._build_output(), f, ensure_ascii=False, indent=2)
            self._log("info", f"[SAVE] Auto-saved → {out_file}")
            return out_file
        except Exception as e:
            self._log("err", f"[ERR ] Auto-save failed: {e}")
            return None

    def _export_json(self):
        from tkinter import filedialog
        if not self._all_cve:
            messagebox.showinfo("NO DATA", "Nothing to export yet.")
            return
        product = self.ent_product.get().strip()
        yr_raw  = self.ent_year.get().strip()
        version = self.ent_version.get().strip()
        safe    = product.replace(" ", "_").replace("/", "-")
        yr_safe = yr_raw.replace("-", "_")
        default_name = f"{safe}_{yr_safe}_{version}_final.json"

        path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON", "*.json"), ("All files", "*.*")],
            initialdir=_SCRIPT_DIR,
            initialfile=default_name)
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(self._build_output(), f, ensure_ascii=False, indent=2)
            self._log("info", f"[SAVE] Exported → {path}")
            messagebox.showinfo("EXPORT COMPLETE", f"File saved:\n{path}")
        except Exception as e:
            self._log("err", f"[ERR ] Export failed: {e}")
            messagebox.showerror("EXPORT ERROR", str(e))


# ══════════════════════════════════════════════════════════════════════════════
if __name__ == "__main__":
    app = App()
    app.mainloop()
