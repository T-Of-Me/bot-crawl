# duckduckgo_cve_batch.py
# Dùng DuckDuckGo thay Google — không bị block datacenter IP
# Dependencies: pip install playwright beautifulsoup4
#               playwright install chromium
# Usage:
#   python duckduckgo_cve_batch.py <product> <year> <version> [--start N] [--vps]
#
# Ví dụ:
#   python duckduckgo_cve_batch.py "nginx-ui" 2026 2.3.3
#   python duckduckgo_cve_batch.py "nginx-ui" 2026 2.3.3 --vps

import json
import random
import re
import sys
import time
from urllib.parse import quote_plus
from bs4 import BeautifulSoup
from playwright.sync_api import sync_playwright, Page

# ── Globals — set từ CLI args ─────────────────────────────────────────────────
TARGET_PRODUCT: str = ""
TARGET_VERSION: str = ""
TARGET_YEAR:    str = ""
REQUIRED_TERMS: list[str] = []
QUERIES:        list[str] = []
CVE_RE_YEAR:    re.Pattern = re.compile(r'CVE-\d{4}-\d{4,7}')

DELAY_SECONDS = 2
MAX_PAGES     = 5   # DDG trả ~30 kết quả/trang → 5 trang = 150 kết quả/query
MAX_RETRIES   = 3

CVE_RE      = re.compile(r'CVE-\d{4}-\d{4,7}')
GHSA_RE     = re.compile(r'GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}', re.IGNORECASE)
POC_KEYWORDS = {"poc", "exploit", "proof-of-concept", "proof_of_concept"}

_SKIP_DOMAINS = {
    "duckduckgo.com", "www.duckduckgo.com",
}

# ── helpers ───────────────────────────────────────────────────────────────────
def _is_external(href: str) -> bool:
    if not href or not href.startswith("http"):
        return False
    try:
        from urllib.parse import urlparse
        host = urlparse(href).netloc.lower().lstrip("www.")
        return not any(host == d or host.endswith("." + d) for d in _SKIP_DOMAINS)
    except Exception:
        return False

def _is_poc(url: str, text: str) -> bool:
    combined = (url + " " + text).lower()
    return any(k in combined for k in POC_KEYWORDS)

def _matches_target(url: str, text: str) -> bool:
    combined = (url + " " + text).lower()
    hits = sum(1 for t in REQUIRED_TERMS if t.lower() in combined)
    return hits >= 2

def _inject_terms(query: str, terms: list[str]) -> str:
    q = query
    for term in terms:
        if term.lower() not in q.lower():
            q = q + f" {term}"
    return q

def build_queries(product: str, year: str, version: str) -> list[str]:
    p, v, y = product, version, year
    raw = [
        f'{p} {v} vulnerability {y}',
        f'{p} {v} CVE {y}',
        f'{p} {v} authentication bypass {y}',
        f'{p} {v} security advisory {y}',
        f'{p} {v} remote code execution {y}',
        f'{p} {v} RCE {y}',
        f'{p} {v} poc exploit {y}',
        f'{p} {v} exploit {y}',
        f'site:github.com {p} {v} CVE-{y}',
        f'site:github.com {p} {v} poc {y}',
        f'site:nvd.nist.gov {p} {v} {y}',
        f'site:exploit-db.com {p} {v} {y}',
        f'site:securityaffairs.com {p} {v} {y}',
        f'intitle:"security advisory" {p} {v} {y}',
        f'intitle:analysis {p} {v} CVE {y}',
        f'intitle:writeup {p} {v} CVE {y}',
        f'inurl:security {p} {v} advisory {y}',
        f'inurl:exploit {p} {v} {y}',
        f'{p} {v} site:nvd.nist.gov {y}',
        f'{p} {v} site:cvedetails.com {y}',
        f'{p} {v} site:github.com {y}',
        f'site:github.com {p} fix patch {v} {y}',
        f'GHSA {p} site:github.com {v} {y}',
        f'{p} {v} nuclei suricata yara {y}',
        f'{p} {v} backup detection {y}',
        f'{p} {v} patch release {y}',
        f'"{p}" "{v}" vulnerability {y}',
        f'"{p}" CVE-{y} exploit',
        f'"{p}" "{v}" CVE-{y}',
    ]
    terms = [product, version, year]
    return list(dict.fromkeys(_inject_terms(q, terms) for q in raw))

# ── DDG URL builder ───────────────────────────────────────────────────────────
def _ddg_url(query: str, page_num: int) -> str:
    q = quote_plus(query)
    if page_num == 0:
        return f"https://html.duckduckgo.com/html/?q={q}&kl=us-en"
    return f"https://html.duckduckgo.com/html/?q={q}&s={page_num * 30}&kl=us-en"

# ── Parser DDG HTML ───────────────────────────────────────────────────────────
def parse_results(html: str) -> list[dict]:
    soup = BeautifulSoup(html, "html.parser")
    results = []
    seen: set[str] = set()

    # Thử selector chính: <a class="result__a">
    candidates = soup.find_all("a", class_="result__a", href=True)

    # Fallback: tìm bất kỳ <a> bên trong div.result có href external
    if not candidates:
        for div in soup.find_all("div", class_=lambda c: c and "result" in c):
            a = div.find("a", href=True)
            if a and a.get("href", "").startswith("http"):
                candidates.append(a)

    for a in candidates:
        href = a.get("href", "")
        # DDG đôi khi dùng redirect URL: //duckduckgo.com/l/?uddg=...
        if "duckduckgo.com/l/" in href:
            from urllib.parse import urlparse, parse_qs, unquote
            qs = parse_qs(urlparse(href).query)
            href = unquote(qs.get("uddg", [href])[0])
        if not href.startswith("http") or href in seen:
            continue
        if any(d in href for d in _SKIP_DOMAINS):
            continue
        seen.add(href)

        title = a.get_text(" ", strip=True)
        snippet = ""
        parent = a.find_parent("div", class_=lambda c: c and "result" in c)
        if parent:
            s = parent.find("a", class_="result__snippet")
            if not s:
                s = parent.find(class_="result__snippet")
            if s:
                snippet = s.get_text(" ", strip=True)

        results.append({"title": title, "url": href, "snippet": snippet})

    return results

# ── Playwright browser ────────────────────────────────────────────────────────
_PAGE: Page | None = None
_PW   = None
_BR   = None

def init_browser() -> bool:
    global _PAGE, _PW, _BR
    is_vps = "--vps" in sys.argv
    print(f"[*] Khởi động Chromium... headless={is_vps}", file=sys.stderr)
    try:
        _PW = sync_playwright().start()
        _BR = _PW.chromium.launch(
            headless=is_vps,
            args=[
                "--lang=en-US",
                "--no-sandbox",
                "--disable-blink-features=AutomationControlled",
                "--disable-dev-shm-usage",
                "--disable-gpu",
                "--window-size=1280,800",
            ],
        )
        ctx = _BR.new_context(
            locale="en-US",
            viewport={"width": 1280, "height": 800},
            user_agent=(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/124.0.0.0 Safari/537.36"
            ),
        )
        _PAGE = ctx.new_page()
        _PAGE.goto("https://html.duckduckgo.com/html/", wait_until="domcontentloaded", timeout=30000)
        print("[*] Browser ready", file=sys.stderr)
        return True
    except Exception as exc:
        print(f"[!] Browser init failed: {exc}", file=sys.stderr)
        return False

def close_browser():
    global _PW, _BR
    try:
        if _BR: _BR.close()
        if _PW: _PW.stop()
    except Exception:
        pass

def _load_first_page(query: str) -> str | None:
    """Load trang đầu tiên của DDG search."""
    url = _ddg_url(query, 0)
    try:
        _PAGE.goto(url, wait_until="domcontentloaded", timeout=30000)
        try:
            _PAGE.wait_for_selector(".result__a, .no-results", timeout=8000)
        except Exception:
            pass
        time.sleep(2)
        html = _PAGE.content()
    except Exception as e:
        print(f"  [!] goto error: {e}", file=sys.stderr)
        return None

    low = html.lower()
    if "duckduckgo" not in low or len(html) < 500:
        print(f"  [!] DDG block/empty page (len={len(html)})", file=sys.stderr)
        return None
    return html

def _click_next_page() -> str | None:
    """Click nút 'More Results' để lấy trang tiếp theo. Trả về HTML mới hoặc None."""
    try:
        next_btn = _PAGE.query_selector("input[value='Next'], input[value='More Results']")
        if not next_btn:
            return None
        next_btn.click()
        try:
            _PAGE.wait_for_selector(".result__a", timeout=8000)
        except Exception:
            pass
        time.sleep(2)
        return _PAGE.content()
    except Exception as e:
        print(f"  [!] next page error: {e}", file=sys.stderr)
        return None

# ── fetch one query ───────────────────────────────────────────────────────────
def fetch_query(query: str) -> dict:
    cve_map: dict[str, dict] = {}
    pages_fetched = 0

    # Trang đầu
    html = _load_first_page(query)
    if html is None:
        return {"query": query, "error": "block / timeout", "cve_list": []}

    for page_num in range(MAX_PAGES):
        pages_fetched += 1
        parsed = parse_results(html)

        print(f"  page {page_num + 1}: {len(parsed)} results", file=sys.stderr)

        if not parsed:
            break

        for item in parsed:
            combined = f"{item['title']} {item['snippet']} {item['url']}"
            # Chỉ cần có CVE năm target — DDG đã filter theo query rồi
            cve_ids = list(dict.fromkeys(CVE_RE_YEAR.findall(combined)))
            poc     = _is_poc(item["url"], combined)

            for cve_id in cve_ids:
                if cve_id not in cve_map:
                    cve_map[cve_id] = {"cve_id": cve_id, "links": [], "poc_links": []}
                entry = cve_map[cve_id]
                if item["url"] not in entry["links"]:
                    entry["links"].append(item["url"])
                if poc and item["url"] not in entry["poc_links"]:
                    entry["poc_links"].append(item["url"])

        if page_num + 1 >= MAX_PAGES:
            break

        # Click Next để lấy trang tiếp
        time.sleep(random.uniform(1.5, 2.5))
        html = _click_next_page()
        if html is None:
            break  # hết trang

    cve_list = []
    for c in cve_map.values():
        row = {"cve_id": c["cve_id"], "links": c["links"]}
        if c["poc_links"]:
            row["poc_links"] = c["poc_links"]
        cve_list.append(row)

    return {
        "query": query,
        "pages_fetched": pages_fetched,
        "total_cve_found": len(cve_list),
        "cve_list": cve_list,
    }

# ── progress ──────────────────────────────────────────────────────────────────
PROGRESS_FILE = "ddg_batch_progress.json"

def load_progress() -> dict:
    try:
        with open(PROGRESS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        data["all_cve"] = {
            k: v for k, v in data.get("all_cve", {}).items()
            if CVE_RE_YEAR.match(k)
        }
        return data
    except Exception:
        return {"completed": [], "all_cve": {}, "total_queries": 0}

def save_progress(progress: dict):
    with open(PROGRESS_FILE, "w", encoding="utf-8") as f:
        json.dump(progress, f, ensure_ascii=False, indent=2)

# ── main ──────────────────────────────────────────────────────────────────────
def main():
    global TARGET_PRODUCT, TARGET_VERSION, TARGET_YEAR, REQUIRED_TERMS, QUERIES, CVE_RE_YEAR

    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if len(args) < 3:
        print(
            "Usage: python duckduckgo_cve_batch.py <product> <year> <version> [--start N] [--vps]\n"
            'Ví dụ: python duckduckgo_cve_batch.py "nginx-ui" 2026 2.3.3',
            file=sys.stderr,
        )
        sys.exit(1)

    TARGET_PRODUCT = args[0]
    TARGET_YEAR    = args[1]
    TARGET_VERSION = args[2]
    REQUIRED_TERMS = [TARGET_PRODUCT, TARGET_VERSION, TARGET_YEAR]
    CVE_RE_YEAR    = re.compile(rf'CVE-{re.escape(TARGET_YEAR)}-\d{{4,7}}')
    QUERIES        = build_queries(TARGET_PRODUCT, TARGET_YEAR, TARGET_VERSION)

    # --progress-file support
    if "--progress-file" in sys.argv:
        global PROGRESS_FILE
        try:
            PROGRESS_FILE = sys.argv[sys.argv.index("--progress-file") + 1]
        except IndexError:
            pass

    print(f"[*] Target: {TARGET_PRODUCT} | version: {TARGET_VERSION} | year: {TARGET_YEAR}", file=sys.stderr)
    print(f"[*] Engine: DuckDuckGo | Tổng queries: {len(QUERIES)}", file=sys.stderr)

    start_from = 1
    if "--start" in sys.argv:
        try:
            start_from = int(sys.argv[sys.argv.index("--start") + 1])
        except (IndexError, ValueError):
            pass

    if not init_browser():
        sys.exit(1)

    progress = load_progress()
    all_cve: dict[str, set] = {k: set(v) for k, v in progress["all_cve"].items()}

    total   = len(QUERIES)
    retries = 0
    i       = start_from

    while i <= total:
        query = QUERIES[i - 1]
        print(f"[{i}/{total}] {query}", file=sys.stderr)

        result = fetch_query(query)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        print("", flush=True)

        if "error" in result:
            retries += 1
            save_progress({"completed": list(range(1, i)), "all_cve": {k: list(v) for k, v in all_cve.items()}, "total_queries": total})

            if retries > MAX_RETRIES:
                print(f"[!] Thử {MAX_RETRIES} lần vẫn lỗi. Dừng.", file=sys.stderr)
                close_browser()
                sys.exit(1)

            print(f"[!] Lỗi tại query {i} (lần {retries}/{MAX_RETRIES}). Restart browser...", file=sys.stderr)
            close_browser()
            time.sleep(random.uniform(5, 10))
            if not init_browser():
                sys.exit(1)
            continue

        retries = 0

        for c in result.get("cve_list", []):
            cid = c["cve_id"]
            if cid not in all_cve:
                all_cve[cid] = set()
            all_cve[cid].update(c["links"])

        save_progress({"completed": list(range(1, i + 1)), "all_cve": {k: list(v) for k, v in all_cve.items()}, "total_queries": total})

        if i < total:
            time.sleep(DELAY_SECONDS + random.uniform(1.0, 2.0))

        i += 1

    summary = {
        "summary": {
            "total_queries": total,
            "unique_cve_found": len(all_cve),
            "cve_list": [
                {"cve_id": cid, "links": sorted(urls)}
                for cid, urls in sorted(all_cve.items())
            ],
        }
    }

    output = json.dumps(summary, indent=2, ensure_ascii=False)
    print(output)

    safe_product = TARGET_PRODUCT.replace(" ", "_").replace("/", "-")
    out_file = f"{safe_product}_{TARGET_YEAR}_{TARGET_VERSION}_ddg_results.json"
    with open(out_file, "w", encoding="utf-8") as f:
        f.write(output)
    print(f"\n[*] Đã lưu: {out_file}", file=sys.stderr)

    close_browser()


if __name__ == "__main__":
    main()
