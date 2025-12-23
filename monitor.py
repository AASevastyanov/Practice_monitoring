import argparse
import csv
import datetime as dt
import hashlib
import json
import os
import re
import time
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, asdict
from typing import Any, Dict, List, Optional, Tuple, Set
from urllib.parse import urljoin, urlparse, urlunparse

import requests
from bs4 import BeautifulSoup
from xml.etree import ElementTree as ET


SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]

DEFAULT_BASELINE_FILE = "baseline.json"


def now_ts() -> str:
    return dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def ensure_dir(path: str) -> None:
    os.makedirs(path, exist_ok=True)


def load_json(path: str) -> Any:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def save_json(path: str, data: Any) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def write_csv(path: str, rows: List[Dict[str, Any]], fieldnames: List[str]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in fieldnames})


def append_csv(path: str, row: Dict[str, Any], fieldnames: List[str]) -> None:
    exists = os.path.exists(path)
    with open(path, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        if not exists:
            w.writeheader()
        w.writerow({k: row.get(k, "") for k in fieldnames})


def strip_fragment(u: str) -> str:
    p = urlparse(u)
    p = p._replace(fragment="")
    return urlunparse(p)


def normalize_url_for_compare(u: str) -> str:
    u = strip_fragment(u).strip()
    if u.endswith("/"):
        u = u[:-1]
    return u


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()


def is_html(content_type: str) -> bool:
    return "text/html" in (content_type or "").lower()


def is_probably_binary(content_type: str) -> bool:
    ct = (content_type or "").lower()
    return any(x in ct for x in ["image/", "application/pdf", "application/zip", "application/octet-stream"])


def same_domain(url: str, base_domain: str) -> bool:
    try:
        return urlparse(url).netloc.lower() == base_domain.lower()
    except Exception:
        return False


def tls_days_to_expiry(hostname: str, timeout_sec: int = 5) -> Optional[int]:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=timeout_sec) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
        not_after = cert.get("notAfter")
        if not not_after:
            return None
        exp = dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
        delta = exp - dt.datetime.utcnow()
        return int(delta.total_seconds() // 86400)
    except Exception:
        return None


def normalize_visible_text(html: str, ignore_text_regex: List[str]) -> str:
    soup = BeautifulSoup(html or "", "html.parser")

    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()

    text = soup.get_text(separator=" ", strip=True)
    text = re.sub(r"\s+", " ", text).strip()

    for pat in ignore_text_regex or []:
        try:
            text = re.sub(pat, "", text)
        except re.error:
            pass

    text = re.sub(r"\s+", " ", text).strip()
    return text


def extract_user_links(base_url: str, html: str) -> List[str]:
    soup = BeautifulSoup(html or "", "html.parser")
    out: List[str] = []
    for a in soup.find_all("a", href=True):
        href = (a.get("href") or "").strip()
        if not href:
            continue
        if href.startswith(("javascript:", "mailto:", "tel:", "#", "data:")):
            continue
        out.append(urljoin(base_url, href))

    seen = set()
    uniq = []
    for u in out:
        u = strip_fragment(u)
        if u not in seen:
            seen.add(u)
            uniq.append(u)
    return uniq


def seo_a11y_quick_checks(html: str, base_url: str) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    soup = BeautifulSoup(html or "", "html.parser")
    issues: List[Dict[str, Any]] = []

    title = soup.title.get_text(strip=True) if soup.title else ""
    title_len = len(title)

    desc = ""
    md = soup.find("meta", attrs={"name": re.compile(r"^description$", re.I)})
    if md and md.get("content"):
        desc = str(md.get("content")).strip()
    desc_len = len(desc)

    h1_count = len(soup.find_all("h1"))
    lang_present = 1 if (soup.html and soup.html.get("lang")) else 0

    viewport_present = 1 if soup.find("meta", attrs={"name": re.compile(r"^viewport$", re.I)}) else 0
    canonical_present = 1 if soup.find("link", rel=lambda x: x and "canonical" in [t.lower() for t in x]) else 0

    imgs = soup.find_all("img")
    images_total = len(imgs)
    images_missing_alt = 0
    for img in imgs:
        alt = img.get("alt")
        if alt is None or str(alt).strip() == "":
            images_missing_alt += 1

    links = soup.find_all("a")
    links_total = len(links)
    links_bad_text = 0
    bad_words = {"тут", "здесь", "сюда", "click", "link"}
    for a in links:
        text = a.get_text(" ", strip=True).lower()
        if text in bad_words:
            links_bad_text += 1

    inputs = soup.find_all(["input", "select", "textarea"])
    inputs_total = len(inputs)
    inputs_without_label = 0
    for inp in inputs:
        inp_id = inp.get("id")
        has_label = False
        if inp_id:
            if soup.find("label", attrs={"for": inp_id}):
                has_label = True
        if inp.get("aria-label") or inp.get("aria-labelledby"):
            has_label = True
        if inputs_total > 0 and not has_label:
            inputs_without_label += 1

    if title_len == 0:
        issues.append({"severity": "P3", "category": "SEO", "what": "Нет <title>", "details": "Страница без заголовка вкладки"})
    elif title_len < 10 or title_len > 70:
        issues.append({"severity": "P3", "category": "SEO", "what": "Сомнительная длина <title>", "details": f"title_len={title_len} (рекоменд. 10-70)"})

    if desc_len == 0:
        issues.append({"severity": "P3", "category": "SEO", "what": "Нет meta description", "details": "Сниппет в поиске будет хуже"})
    elif desc_len < 50 or desc_len > 180:
        issues.append({"severity": "P3", "category": "SEO", "what": "Сомнительная длина description", "details": f"desc_len={desc_len} (рекоменд. 50-180)"})

    if h1_count == 0:
        issues.append({"severity": "P3", "category": "Content", "what": "Нет H1", "details": "Слабая структура заголовков"})
    elif h1_count > 1:
        issues.append({"severity": "P3", "category": "Content", "what": "Несколько H1", "details": f"h1_count={h1_count}"})

    if not viewport_present:
        issues.append({"severity": "P2", "category": "UX", "what": "Нет meta viewport", "details": "Мобильная адаптация может страдать"})

    if not lang_present:
        issues.append({"severity": "P3", "category": "A11y", "what": "Нет lang у <html>", "details": "Скринридеры хуже определяют язык"})

    if images_total > 0 and images_missing_alt > 0:
        issues.append({"severity": "P3", "category": "A11y", "what": "Есть изображения без alt", "details": f"{images_missing_alt}/{images_total} без alt"})

    if inputs_total > 0 and inputs_without_label > 0:
        issues.append({"severity": "P2", "category": "A11y", "what": "Поля формы без label/aria-label", "details": f"{inputs_without_label}/{inputs_total} без label"})

    metrics = {
        "title_len": title_len,
        "desc_len": desc_len,
        "h1_count": h1_count,
        "lang_present": lang_present,
        "viewport_present": viewport_present,
        "canonical_present": canonical_present,
        "images_total": images_total,
        "images_missing_alt": images_missing_alt,
        "links_total": links_total,
        "links_bad_text": links_bad_text,
        "inputs_total": inputs_total,
        "inputs_without_label": inputs_without_label,
    }
    return metrics, issues


def score_page(metrics: Dict[str, Any]) -> int:
    score = 100
    if metrics.get("title_len", 0) == 0:
        score -= 15
    if metrics.get("desc_len", 0) == 0:
        score -= 10
    h1 = metrics.get("h1_count", 0)
    if h1 == 0:
        score -= 10
    elif h1 > 1:
        score -= 5
    if metrics.get("viewport_present", 1) == 0:
        score -= 10
    if metrics.get("lang_present", 1) == 0:
        score -= 5
    imgs_total = metrics.get("images_total", 0)
    imgs_miss = metrics.get("images_missing_alt", 0)
    if imgs_total > 0 and imgs_miss > 0:
        score -= min(10, int(10 * imgs_miss / max(1, imgs_total)))
    inputs_total = metrics.get("inputs_total", 0)
    inputs_miss = metrics.get("inputs_without_label", 0)
    if inputs_total > 0 and inputs_miss > 0:
        score -= min(15, int(15 * inputs_miss / max(1, inputs_total)))
    return max(0, score)


@dataclass
class PageResult:
    timestamp: str
    url: str
    final_url: str
    status_code: str
    ok: int
    ttfb_ms: str
    total_ms: str
    bytes: int
    content_type: str
    changed: str
    hash: str

    hdr_hsts: int
    hdr_csp: int
    hdr_xfo: int
    hdr_xcto: int
    hdr_ref: int
    hdr_perm: int

    score: int
    title_len: int
    desc_len: int
    h1_count: int
    viewport_present: int
    lang_present: int
    images_missing_alt: int
    inputs_without_label: int


def fetch_url(session: requests.Session, url: str, timeout_sec: int, user_agent: str, max_bytes: int = 2_000_000) -> Tuple[Dict[str, Any], str]:
    headers = {"User-Agent": user_agent, "Accept": "*/*"}
    started = time.perf_counter()
    ttfb_ms = None
    total_ms = None
    body_text = ""

    try:
        with session.get(url, headers=headers, timeout=timeout_sec, allow_redirects=True, stream=True) as r:
            first_chunk = b""
            for chunk in r.iter_content(chunk_size=4096):
                if chunk:
                    first_chunk = chunk
                    break
            ttfb_ms = int((time.perf_counter() - started) * 1000)

            raw = first_chunk
            remaining = max(0, max_bytes - len(raw))
            if remaining > 0:
                for chunk in r.iter_content(chunk_size=16384):
                    if not chunk:
                        continue
                    raw += chunk
                    if len(raw) >= max_bytes:
                        break

            total_ms = int((time.perf_counter() - started) * 1000)

            content_type = r.headers.get("Content-Type", "")
            bytes_downloaded = len(raw)

            if is_probably_binary(content_type):
                body_text = ""
            else:
                try:
                    body_text = raw.decode(r.encoding or "utf-8", errors="ignore")
                except Exception:
                    body_text = raw.decode("utf-8", errors="ignore")

            sec_map = {
                "hsts": 1 if "Strict-Transport-Security" in r.headers else 0,
                "csp": 1 if "Content-Security-Policy" in r.headers else 0,
                "xfo": 1 if "X-Frame-Options" in r.headers else 0,
                "xcto": 1 if "X-Content-Type-Options" in r.headers else 0,
                "ref": 1 if "Referrer-Policy" in r.headers else 0,
                "perm": 1 if "Permissions-Policy" in r.headers else 0,
            }

            meta = {
                "status_code": r.status_code,
                "final_url": r.url,
                "content_type": content_type,
                "bytes": bytes_downloaded,
                "ttfb_ms": ttfb_ms,
                "total_ms": total_ms,
                "sec": sec_map,
                "error": "",
            }
            return meta, body_text
    except Exception as e:
        total_ms = int((time.perf_counter() - started) * 1000)
        meta = {
            "status_code": "",
            "final_url": url,
            "content_type": "",
            "bytes": 0,
            "ttfb_ms": "",
            "total_ms": total_ms,
            "sec": {"hsts": 0, "csp": 0, "xfo": 0, "xcto": 0, "ref": 0, "perm": 0},
            "error": str(e),
        }
        return meta, ""


def parse_sitemap_urls(session: requests.Session, sitemap_url: str, timeout_sec: int, user_agent: str, max_urls: int) -> List[str]:
    meta, body = fetch_url(session, sitemap_url, timeout_sec, user_agent, max_bytes=3_000_000)
    if not body or meta.get("status_code") in ["", None]:
        return []

    txt = body.strip()
    if "<" not in txt:
        return []

    def strip_ns(tag: str) -> str:
        return tag.split("}", 1)[-1] if "}" in tag else tag

    urls: List[str] = []
    try:
        root = ET.fromstring(txt.encode("utf-8", errors="ignore"))
        root_tag = strip_ns(root.tag).lower()

        if "sitemapindex" in root_tag:
            locs = []
            for sm in root.findall(".//"):
                if strip_ns(sm.tag).lower() == "loc" and sm.text:
                    locs.append(sm.text.strip())
            for loc in locs:
                if len(urls) >= max_urls:
                    break
                child = parse_sitemap_urls(session, loc, timeout_sec, user_agent, max_urls - len(urls))
                urls.extend(child)
            return urls[:max_urls]

        if "urlset" in root_tag:
            for el in root.findall(".//"):
                if strip_ns(el.tag).lower() == "loc" and el.text:
                    urls.append(el.text.strip())
                    if len(urls) >= max_urls:
                        break
            return urls[:max_urls]
    except Exception:
        return []

    return []


def check_link(session: requests.Session, url: str, timeout_sec: int, user_agent: str, retries: int) -> Tuple[bool, str, str]:
    headers = {"User-Agent": user_agent, "Accept": "*/*"}
    last_err = ""
    for attempt in range(retries + 1):
        try:
            r = session.head(url, headers=headers, timeout=timeout_sec, allow_redirects=True)
            sc = r.status_code
            if sc in [405] or sc >= 400:
                r = session.get(url, headers=headers, timeout=timeout_sec, allow_redirects=True)
                sc = r.status_code
            return (sc < 400, str(sc), "")
        except Exception as e:
            last_err = str(e)
            if attempt < retries:
                time.sleep(0.6 * (2 ** attempt))
    return (False, "", last_err)


def evaluate_expectations(body_text: str, expect: Dict[str, Any], status_code: Any) -> Tuple[bool, str]:
    errors: List[str] = []
    exp_status = expect.get("status")
    if exp_status is not None and str(status_code) != "" and int(status_code) != int(exp_status):
        errors.append(f"status {status_code} != expected {exp_status}")

    low = (body_text or "").lower()

    for s in expect.get("contains", []) or []:
        if str(s).lower() not in low:
            errors.append(f"missing contains: {s}")

    contains_any = expect.get("contains_any", []) or []
    if contains_any:
        ok_any = any(str(s).lower() in low for s in contains_any)
        if not ok_any:
            errors.append(f"missing contains_any: {contains_any}")

    for s in expect.get("not_contains", []) or []:
        if str(s).lower() in low:
            errors.append(f"found not_contains: {s}")

    return (len(errors) == 0, "; ".join(errors))


def crawl_internal(session: requests.Session, seed_urls: List[str], base_domain: str, timeout_sec: int, user_agent: str, max_pages: int, max_depth: int) -> List[str]:
    seen: Set[str] = set()
    q: List[Tuple[str, int]] = []

    for u in seed_urls:
        u = strip_fragment(u)
        if same_domain(u, base_domain):
            q.append((u, 0))

    out: List[str] = []

    while q and len(out) < max_pages:
        url, depth = q.pop(0)
        key = normalize_url_for_compare(url)
        if key in seen:
            continue
        seen.add(key)

        meta, body = fetch_url(session, url, timeout_sec, user_agent, max_bytes=1_000_000)
        out.append(url)

        if depth >= max_depth:
            continue
        if not body or not is_html(meta.get("content_type", "")):
            continue

        links = extract_user_links(meta.get("final_url", url), body)
        for link in links:
            link = strip_fragment(link)
            if not same_domain(link, base_domain):
                continue
            if normalize_url_for_compare(link) in seen:
                continue
            q.append((link, depth + 1))

    return out


def render_html_report(run_summary: Dict[str, Any], pages: List[Dict[str, Any]], issues: List[Dict[str, Any]], broken: List[Dict[str, Any]]) -> str:
    def esc(s: Any) -> str:
        s = "" if s is None else str(s)
        return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                  .replace('"', "&quot;").replace("'", "&#39;"))

    rows_pages = "\n".join(
        f"<tr><td>{esc(p['url'])}</td><td>{esc(p['status_code'])}</td><td>{esc(p['total_ms'])}</td><td>{esc(p['ttfb_ms'])}</td><td>{esc(p['bytes'])}</td><td>{esc(p['score'])}</td></tr>"
        for p in pages
    )
    rows_issues = "\n".join(
        f"<tr><td>{esc(i['severity'])}</td><td>{esc(i['category'])}</td><td>{esc(i['url'])}</td><td>{esc(i['what'])}</td><td>{esc(i['details'])}</td></tr>"
        for i in issues[:200]
    )
    rows_broken = "\n".join(
        f"<tr><td>{esc(b['from_page'])}</td><td>{esc(b['link_url'])}</td><td>{esc(b['status_code'])}</td><td>{esc(b['error'])}</td></tr>"
        for b in broken[:200]
    )

    return f"""<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<title>Отчет мониторинга - {esc(run_summary.get('timestamp',''))}</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
body{{font-family:Arial, sans-serif; margin:20px; color:#111;}}
h1{{margin:0 0 10px 0;}}
.card{{border:1px solid #ddd; border-radius:10px; padding:12px; margin:12px 0;}}
table{{border-collapse:collapse; width:100%;}}
th,td{{border:1px solid #ddd; padding:8px; font-size:13px; vertical-align:top;}}
th{{background:#f6f6f6;}}
.bad{{color:#b00020; font-weight:bold;}}
.warn{{color:#8a5a00; font-weight:bold;}}
.small{{font-size:12px; color:#444;}}
</style>
</head>
<body>
<h1>Отчет мониторинга сайта приемной комиссии КФУ</h1>
<div class="small">Сформировано: {esc(run_summary.get('timestamp',''))}</div>

<div class="card">
<b>Итоги</b><br>
URL проверено: {esc(run_summary.get('pages_total'))}<br>
Доступны (ok): {esc(run_summary.get('ok'))}<br>
Ошибки доступности: {esc(run_summary.get('not_ok'))}<br>
Медленные (warn/crit): {esc(run_summary.get('slow_warn'))}/{esc(run_summary.get('slow_crit'))}<br>
Изменения контента: {esc(run_summary.get('changed'))}<br>
Проблем (issues): {esc(run_summary.get('issues_total'))}<br>
Проблемных ссылок: {esc(run_summary.get('broken_links'))}<br>
TLS до истечения (дней): {esc(run_summary.get('tls_days_left'))}
</div>

<div class="card">
<b>Страницы</b>
<table>
<tr><th>URL</th><th>status</th><th>total_ms</th><th>ttfb_ms</th><th>bytes</th><th>score</th></tr>
{rows_pages}
</table>
</div>

<div class="card">
<b>Проблемы (issues)</b>
<table>
<tr><th>sev</th><th>cat</th><th>url</th><th>what</th><th>details</th></tr>
{rows_issues}
</table>
</div>

<div class="card">
<b>Проблемные ссылки</b>
<table>
<tr><th>from</th><th>link</th><th>status</th><th>error</th></tr>
{rows_broken}
</table>
</div>

</body></html>"""


def main() -> None:
    ap = argparse.ArgumentParser(description="KPFU TechPractice external audit v2 (monitor + crawl + quality + history + html report).")
    ap.add_argument("--config", required=True, help="Path to config.json")
    ap.add_argument("--out", default="reports", help="Output directory root")
    ap.add_argument("--baseline", default=DEFAULT_BASELINE_FILE, help="Baseline JSON file (hashes)")
    ap.add_argument("--update-baseline", action="store_true", help="Update baseline hashes to current run")
    args = ap.parse_args()

    cfg = load_json(args.config)

    timeout_sec = int(cfg.get("timeout_sec", 20))
    max_workers = int(cfg.get("max_workers", 12))
    user_agent = str(cfg.get("user_agent", "KPFU-TechPractice-Audit/2.0"))

    targets = cfg.get("targets", {}) or {}
    base_domain = str(targets.get("base_domain", "admissions.kpfu.ru"))
    seed_urls = list(targets.get("seed_urls", []) or [])

    auto = targets.get("auto_discover", {}) or {}
    auto_enabled = bool(auto.get("enabled", True))
    sitemap_candidates = list(auto.get("sitemap_candidates", []) or [])
    max_urls_from_sitemap = int(auto.get("max_urls_from_sitemap", 60))
    auto_only_same = bool(auto.get("only_same_domain", True))

    crawl_cfg = targets.get("crawl", {}) or {}
    crawl_enabled = bool(crawl_cfg.get("enabled", True))
    crawl_max_pages = int(crawl_cfg.get("max_pages", 80))
    crawl_max_depth = int(crawl_cfg.get("max_depth", 2))

    hashing = cfg.get("hashing", {}) or {}
    hash_mode = str(hashing.get("mode", "visible_text"))
    ignore_text_regex = list(hashing.get("ignore_text_regex", []) or [])

    thresholds = cfg.get("thresholds", {}) or {}
    slow_warn_ms = int(thresholds.get("slow_ms_warn", 2500))
    slow_crit_ms = int(thresholds.get("slow_ms_crit", 5000))

    link_cfg = cfg.get("link_check", {}) or {}
    link_enabled = bool(link_cfg.get("enabled", True))
    max_links_per_page = int(link_cfg.get("max_links_per_page", 80))
    same_domain_only = bool(link_cfg.get("same_domain_only", True))
    retries = int(link_cfg.get("retries", 2))

    ignore_regexes = link_cfg.get("ignore_regex", [r"/wp-json/oembed/"]) or []
    ignore_re = [re.compile(p) for p in ignore_regexes]

    ignore_ext = set(e.lower() for e in (link_cfg.get("ignore_extensions", []) or []))

    expectations = list(cfg.get("expectations", []) or [])

    baseline: Dict[str, str] = {}
    baseline_exists = os.path.exists(args.baseline)
    if baseline_exists:
        try:
            baseline = load_json(args.baseline) or {}
        except Exception:
            baseline = {}

    run_id = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    run_dir = os.path.join(args.out, run_id)
    ensure_dir(run_dir)
    ensure_dir(os.path.join(args.out, "history"))

    session = requests.Session()

    discovered: List[str] = []
    if auto_enabled:
        for sm in sitemap_candidates:
            urls = parse_sitemap_urls(session, sm, timeout_sec, user_agent, max_urls_from_sitemap)
            if urls:
                discovered = urls
                break
        if auto_only_same:
            discovered = [u for u in discovered if same_domain(u, base_domain)]

    crawled: List[str] = []
    if crawl_enabled:
        crawled = crawl_internal(session, seed_urls, base_domain, timeout_sec, user_agent, crawl_max_pages, crawl_max_depth)

    urls_set: Dict[str, str] = {}
    for u in seed_urls + discovered + crawled:
        u = strip_fragment(u)
        if not u.startswith("http"):
            continue
        if same_domain(u, base_domain) or urlparse(u).netloc.lower() == base_domain.lower():
            urls_set[normalize_url_for_compare(u)] = u
        else:
            urls_set[normalize_url_for_compare(u)] = u

    final_urls = list(urls_set.values())

    pages: List[Dict[str, Any]] = []
    issues: List[Dict[str, Any]] = []
    broken: List[Dict[str, Any]] = []

    new_baseline = dict(baseline)

    fetched: Dict[str, Tuple[Dict[str, Any], str]] = {}

    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        futs = {ex.submit(fetch_url, session, u, timeout_sec, user_agent, 2_000_000): u for u in final_urls}
        for fut in as_completed(futs):
            u = futs[fut]
            meta, body = fut.result()
            fetched[u] = (meta, body)

    for u, (meta, body) in fetched.items():
        status_code = meta.get("status_code", "")
        final_url = meta.get("final_url", u)
        content_type = meta.get("content_type", "")
        ok = 1 if (str(status_code).isdigit() and int(status_code) < 400) else 0
        ttfb_ms = meta.get("ttfb_ms", "")
        total_ms = meta.get("total_ms", "")
        bytes_dl = int(meta.get("bytes", 0))
        err = meta.get("error", "")

        for exp in expectations:
            if exp.get("url") == u:
                exp_ok, exp_err = evaluate_expectations(body, exp.get("expect", {}) or {}, status_code)
                if not exp_ok:
                    issues.append({"severity": "P2", "category": "Expect", "url": u, "what": "Нарушение ожиданий", "details": exp_err})

        if ok and str(total_ms).isdigit():
            ms = int(total_ms)
            if ms >= slow_crit_ms:
                issues.append({"severity": "P2", "category": "Perf", "url": u, "what": "Очень медленно", "details": f"total_ms={ms} (crit>={slow_crit_ms})"})
            elif ms >= slow_warn_ms:
                issues.append({"severity": "P3", "category": "Perf", "url": u, "what": "Медленно", "details": f"total_ms={ms} (warn>={slow_warn_ms})"})

        page_hash = ""
        changed = ""
        if ok and body and (hash_mode == "visible_text") and is_html(content_type):
            vis = normalize_visible_text(body, ignore_text_regex)
            page_hash = sha256_hex(vis) if vis else ""
        elif ok and body and (not is_probably_binary(content_type)):
            page_hash = sha256_hex(re.sub(r"\s+", " ", body).strip())

        if page_hash:
            old = baseline.get(u)
            if old is None:
                changed = ""
                new_baseline[u] = page_hash
            else:
                changed = "1" if (old != page_hash) else "0"
                if args.update_baseline:
                    new_baseline[u] = page_hash

        sec = meta.get("sec", {}) or {}
        if ok:
            if sec.get("csp", 0) == 0:
                issues.append({"severity": "P3", "category": "Security", "url": u, "what": "Нет Content-Security-Policy", "details": "Рекомендуется добавить CSP"})
            if sec.get("xfo", 0) == 0:
                issues.append({"severity": "P3", "category": "Security", "url": u, "what": "Нет X-Frame-Options", "details": "Защита от clickjacking"})
            if sec.get("xcto", 0) == 0:
                issues.append({"severity": "P3", "category": "Security", "url": u, "what": "Нет X-Content-Type-Options", "details": "Рекомендуется nosniff"})
            if sec.get("ref", 0) == 0:
                issues.append({"severity": "P3", "category": "Security", "url": u, "what": "Нет Referrer-Policy", "details": "Рекомендуется настроить"})
            if sec.get("perm", 0) == 0:
                issues.append({"severity": "P3", "category": "Security", "url": u, "what": "Нет Permissions-Policy", "details": "Рекомендуется настроить"})

        q_metrics = {
            "title_len": 0, "desc_len": 0, "h1_count": 0,
            "viewport_present": 1, "lang_present": 1,
            "images_missing_alt": 0, "inputs_without_label": 0
        }
        score = 0
        if ok and is_html(content_type) and body:
            full_metrics, q_issues = seo_a11y_quick_checks(body, final_url)
            score = score_page(full_metrics)
            for qi in q_issues:
                qi["url"] = u
                issues.append(qi)

            q_metrics = {
                "title_len": full_metrics.get("title_len", 0),
                "desc_len": full_metrics.get("desc_len", 0),
                "h1_count": full_metrics.get("h1_count", 0),
                "viewport_present": full_metrics.get("viewport_present", 0),
                "lang_present": full_metrics.get("lang_present", 0),
                "images_missing_alt": full_metrics.get("images_missing_alt", 0),
                "inputs_without_label": full_metrics.get("inputs_without_label", 0),
            }
        else:
            score = 0 if not ok else 50

        if not ok:
            sev = "P1"
            issues.append({"severity": sev, "category": "Availability", "url": u, "what": "Недоступно", "details": f"status={status_code} err={err}"})

        pages.append(asdict(PageResult(
            timestamp=now_ts(),
            url=u,
            final_url=final_url,
            status_code=str(status_code),
            ok=ok,
            ttfb_ms=str(ttfb_ms),
            total_ms=str(total_ms),
            bytes=bytes_dl,
            content_type=str(content_type),
            changed=str(changed),
            hash=str(page_hash),
            hdr_hsts=int(sec.get("hsts", 0)),
            hdr_csp=int(sec.get("csp", 0)),
            hdr_xfo=int(sec.get("xfo", 0)),
            hdr_xcto=int(sec.get("xcto", 0)),
            hdr_ref=int(sec.get("ref", 0)),
            hdr_perm=int(sec.get("perm", 0)),
            score=int(score),
            title_len=int(q_metrics["title_len"]),
            desc_len=int(q_metrics["desc_len"]),
            h1_count=int(q_metrics["h1_count"]),
            viewport_present=int(q_metrics["viewport_present"]),
            lang_present=int(q_metrics["lang_present"]),
            images_missing_alt=int(q_metrics["images_missing_alt"]),
            inputs_without_label=int(q_metrics["inputs_without_label"]),
        )))

    if link_enabled:
        with ThreadPoolExecutor(max_workers=max_workers) as ex:
            futs = []

            for p in pages:
                url = p["url"]
                meta, body = fetched.get(url, ({}, ""))
                if not body:
                    continue
                if p["ok"] != 1:
                    continue
                if not is_html(p["content_type"]):
                    continue

                from_page = p["final_url"] or url
                links = extract_user_links(from_page, body)

                base_cmp = normalize_url_for_compare(from_page)
                filtered = []
                for link in links:
                    link_cmp = normalize_url_for_compare(link)
                    if link_cmp == base_cmp:
                        continue
                    if any(rx.search(link) for rx in ignore_re):
                        continue
                    path = urlparse(link).path.lower()
                    if any(path.endswith(ext) for ext in ignore_ext):
                        continue
                    if same_domain_only and not same_domain(link, base_domain):
                        continue
                    filtered.append(link)

                filtered = filtered[:max_links_per_page]

                for link in filtered:
                    futs.append((from_page, link, ex.submit(check_link, session, link, timeout_sec, user_agent, retries)))

            for from_page, link, fut in futs:
                ok, sc, err = fut.result()
                if not ok:
                    broken.append({
                        "from_page": from_page,
                        "link_url": link,
                        "status_code": sc,
                        "error": err
                    })

    pages_sorted = sorted(pages, key=lambda x: (x["ok"], x["score"], x["total_ms"]), reverse=True)

    pages_csv = os.path.join(run_dir, "pages.csv")
    pages_fields = list(pages_sorted[0].keys()) if pages_sorted else []
    write_csv(pages_csv, pages_sorted, pages_fields)

    issues_sorted = sorted(issues, key=lambda x: (x.get("severity", ""), x.get("category", ""), x.get("url", "")))
    issues_csv = os.path.join(run_dir, "issues.csv")
    if issues_sorted:
        write_csv(issues_csv, issues_sorted, ["severity", "category", "url", "what", "details"])

    broken_csv = os.path.join(run_dir, "broken_links.csv")
    if broken:
        write_csv(broken_csv, broken, ["from_page", "link_url", "status_code", "error"])

    pages_total = len(pages)
    ok_cnt = sum(1 for p in pages if p["ok"] == 1)
    not_ok = pages_total - ok_cnt
    changed_cnt = sum(1 for p in pages if p.get("changed") == "1")
    slow_warn = sum(1 for p in pages if str(p.get("total_ms", "")).isdigit() and int(p["total_ms"]) >= slow_warn_ms)
    slow_crit = sum(1 for p in pages if str(p.get("total_ms", "")).isdigit() and int(p["total_ms"]) >= slow_crit_ms)

    tls_days = tls_days_to_expiry(base_domain, timeout_sec=5)

    run_summary = {
        "timestamp": now_ts(),
        "pages_total": pages_total,
        "ok": ok_cnt,
        "not_ok": not_ok,
        "slow_warn": slow_warn,
        "slow_crit": slow_crit,
        "changed": changed_cnt,
        "issues_total": len(issues),
        "broken_links": len(broken),
        "tls_days_left": "" if tls_days is None else tls_days,
        "run_dir": run_dir,
    }

    md_lines = []
    md_lines.append("# Отчет мониторинга и экспресс-аудита сайта приемной комиссии КФУ\n")
    md_lines.append(f"- Дата/время: {run_summary['timestamp']}\n")
    md_lines.append(f"- Страниц проверено: {pages_total}\n")
    md_lines.append(f"- Доступны (ok): {ok_cnt}\n")
    md_lines.append(f"- Ошибки доступности: {not_ok}\n")
    md_lines.append(f"- Медленные (warn/crit): {slow_warn}/{slow_crit}\n")
    md_lines.append(f"- Изменения контента: {changed_cnt}\n")
    md_lines.append(f"- Проблем (issues): {len(issues)}\n")
    md_lines.append(f"- Проблемных ссылок: {len(broken)}\n")
    md_lines.append(f"- TLS до истечения (дней): {run_summary['tls_days_left']}\n")

    md_lines.append("\n## Топ медленных страниц\n")
    md_lines.append("| URL | total_ms | ttfb_ms | score | status |\n|---|---:|---:|---:|---:|\n")
    slowest = sorted([p for p in pages if str(p.get("total_ms","")).isdigit()], key=lambda x: int(x["total_ms"]) if str(x.get("total_ms","")).isdigit() else 0, reverse=True)[:15]
    for p in slowest:
        md_lines.append(f"| {p['url']} | {p['total_ms']} | {p['ttfb_ms']} | {p['score']} | {p['status_code']} |\n")

    md_lines.append("\n## Топ проблем (issues)\n")
    sev_rank = {"P1": 0, "P2": 1, "P3": 2}
    top_issues = sorted(issues, key=lambda x: (sev_rank.get(x.get("severity","P3"), 9), x.get("category",""), x.get("url","")))[:30]
    for i in top_issues:
        md_lines.append(f"- {i['severity']} [{i['category']}] {i['url']} - {i['what']} - {i['details']}\n")

    summary_md = os.path.join(run_dir, "summary.md")
    with open(summary_md, "w", encoding="utf-8") as f:
        f.write("".join(md_lines))

    html = render_html_report(run_summary, pages_sorted, issues_sorted, broken)
    report_html = os.path.join(run_dir, "report.html")
    with open(report_html, "w", encoding="utf-8") as f:
        f.write(html)

    run_hist_path = os.path.join(args.out, "history", "run_history.csv")
    run_fields = ["timestamp", "pages_total", "ok", "not_ok", "slow_warn", "slow_crit", "changed", "issues_total", "broken_links", "tls_days_left"]
    append_csv(run_hist_path, run_summary, run_fields)

    page_hist_path = os.path.join(args.out, "history", "pages_history.csv")
    page_fields = ["timestamp", "url", "status_code", "ok", "ttfb_ms", "total_ms", "bytes", "score", "changed"]
    for p in pages:
        append_csv(page_hist_path, {k: p.get(k, "") for k in page_fields}, page_fields)

    if (not baseline_exists) or args.update_baseline:
        save_json(args.baseline, new_baseline)

    print(f"[DONE] Reports: {run_dir}")
    print("  - pages.csv (все метрики + score)")
    print("  - issues.csv (список проблем)")
    print("  - summary.md (краткий отчет)")
    print("  - report.html (удобный отчет для препода)")
    if broken:
        print("  - broken_links.csv (только пользовательские <a>, без css/png)")
    print("History:")
    print("  - reports/history/run_history.csv")
    print("  - reports/history/pages_history.csv")


if __name__ == "__main__":
    main()