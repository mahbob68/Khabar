import datetime
import hashlib
import http.cookiejar
import json
import mimetypes
import os
import random
import re
import socket
import ssl
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

import requests
from bs4 import BeautifulSoup

socket.setdefaulttimeout(60)

BASE_DIR = Path(__file__).resolve().parent
CONFIG_FILE = BASE_DIR / "config.json"
HISTORY_FILE = BASE_DIR / "sent_history.json"
COOKIE_FILE = BASE_DIR / "mydot_cookie.txt"

BASE_API = "https://api.mydot.one/mydot/api/v1"
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)

SSL_CONTEXT = ssl.create_default_context()
SSL_CONTEXT.check_hostname = False
SSL_CONTEXT.verify_mode = ssl.CERT_NONE


def log_out(text: str) -> None:
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{now}] {text}", flush=True)


def load_json(path: Path, default):
    if path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            pass
    return default


def save_json(path: Path, data) -> None:
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def text_sha256(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def file_sha256(filepath: Path) -> str:
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def clean_channel_name(raw_name: str) -> str:
    s = raw_name.strip()
    s = re.sub(r"^https?://(www\.)?(t\.me|telegram\.me)/(s/)?", "", s, flags=re.IGNORECASE)
    s = s.split("?")[0].strip("/").split("/")[0]
    return re.sub(r"[^a-zA-Z0-9_]", "", s)


def build_clean_caption(raw_text: str, remove_terms: list, footer: str) -> str:
    text = raw_text or ""
    out_lines = []
    for ln in text.splitlines():
        low = ln.lower()
        if any(t.lower() in low for t in remove_terms if t):
            continue
        if "join" in low and ("🆔" in ln or "➪" in ln or "@" in ln or "t.me" in low):
            continue
        ln = re.sub(r"[ \t]+", " ", ln).strip()
        if ln:
            out_lines.append(ln)
    cleaned = "\n".join(out_lines).strip()
    footer = (footer or "").strip()
    if cleaned and footer:
        return f"{cleaned}\n\n{footer}"
    return cleaned or footer


def is_throttled_response(res: dict) -> bool:
    raw = (res.get("raw") or "").lower()
    return res.get("code") == 429 or "throttled" in raw or "expected available in" in raw


def extract_throttle_seconds(res: dict) -> int:
    jitter = random.randint(3, 8)
    data = res.get("data")
    if isinstance(data, dict) and data.get("retry_after") is not None:
        try:
            return int(float(data["retry_after"])) + jitter
        except (ValueError, TypeError):
            pass
    raw_text = res.get("raw") or ""
    match = re.search(r"Expected available in\s+(\d+(?:\.\d+)?)\s+seconds?", raw_text, re.IGNORECASE)
    if match:
        return int(float(match.group(1))) + jitter
    return 60 + jitter


class MyDotSession:
    def __init__(self, username: str, password: str, cookie_path: Path):
        self.username = username
        self.password = password
        self.cookie_path = str(cookie_path)
        self.cj = http.cookiejar.MozillaCookieJar(self.cookie_path)
        if os.path.exists(self.cookie_path):
            try:
                self.cj.load(ignore_discard=True, ignore_expires=True)
            except Exception:
                pass
        https_handler = urllib.request.HTTPSHandler(context=SSL_CONTEXT)
        cookie_handler = urllib.request.HTTPCookieProcessor(self.cj)
        self.opener = urllib.request.build_opener(https_handler, cookie_handler)

    def reset_cookies(self) -> None:
        self.cj.clear()
        if os.path.exists(self.cookie_path):
            try:
                os.remove(self.cookie_path)
            except Exception:
                pass

    def _get_csrf_token(self) -> str:
        for cookie in self.cj:
            if cookie.name in ("csrftoken", "csrf_token"):
                return cookie.value
        return ""

    def save_cookies(self) -> None:
        try:
            self.cj.save(ignore_discard=True, ignore_expires=True)
        except Exception:
            pass

    def call_api(self, endpoint: str, method: str = "GET", body: dict = None) -> dict:
        url = endpoint if endpoint.startswith("http") else (BASE_API + endpoint)
        m_upper = method.upper()
        for attempt in range(3):
            headers = {
                "Accept": "application/json, text/plain, */*",
                "User-Agent": USER_AGENT,
                "Origin": "https://mydot.one",
                "Referer": "https://mydot.one/",
            }
            csrf = self._get_csrf_token()
            if csrf:
                headers["X-CSRFToken"] = csrf
            data_bytes = None
            if m_upper in ("POST", "PATCH", "PUT"):
                headers["Content-Type"] = "application/json"
                data_bytes = json.dumps(body if body is not None else {}, ensure_ascii=False).encode("utf-8")
            req = urllib.request.Request(url, data=data_bytes, headers=headers, method=m_upper)
            try:
                with self.opener.open(req, timeout=35) as resp:
                    raw = resp.read().decode("utf-8", errors="replace")
                    self.save_cookies()
                    try:
                        parsed = json.loads(raw)
                    except Exception:
                        parsed = None
                    return {"code": resp.getcode(), "data": parsed, "raw": raw}
            except urllib.error.HTTPError as e:
                raw = e.read().decode("utf-8", errors="replace")
                self.save_cookies()
                try:
                    parsed = json.loads(raw)
                except Exception:
                    parsed = None
                return {"code": e.code, "data": parsed, "raw": raw}
            except (urllib.error.URLError, socket.timeout, ConnectionError, OSError) as net_err:
                log_out(f"[WARN] اختلال شبکه ({attempt + 1}/3): {net_err}")
                time.sleep(5)
        return {"code": 0, "data": None, "raw": "Network error"}

    def put_presigned_file(self, upload_url: str, filepath: Path, mime_type: str) -> tuple:
        file_bytes = filepath.read_bytes()
        for attempt in range(3):
            headers = {
                "Content-Type": mime_type,
                "Content-Length": str(len(file_bytes)),
                "User-Agent": USER_AGENT,
            }
            req = urllib.request.Request(upload_url, data=file_bytes, headers=headers, method="PUT")
            try:
                with urllib.request.urlopen(req, context=SSL_CONTEXT, timeout=240) as resp:
                    return resp.getcode() in (200, 201, 204), f"HTTP {resp.getcode()}"
            except urllib.error.HTTPError as e:
                return False, f"HTTP {e.code}: {e.read().decode('utf-8', errors='replace')[:180]}"
            except (urllib.error.URLError, socket.timeout, ConnectionError, OSError) as net_err:
                log_out(f"[WARN] خطای شبکه در آپلود ({attempt + 1}/3): {net_err}")
                time.sleep(5)
        return False, "Upload network timeout"

    def ensure_login(self, force: bool = False) -> bool:
        if force:
            self.reset_cookies()
        log_out(f"[AUTH] در حال ورود به مای‌دات با حساب ({self.username})...")
        login_res = self.call_api("/auth/login/", "POST", {
            "identifier": self.username,
            "password": self.password,
        })
        if login_res["code"] == 200:
            ldata = login_res.get("data") or {}
            uobj = ldata.get("user") if isinstance(ldata.get("user"), dict) else ldata
            log_out(f"[OK] ورود موفق به پیج @{uobj.get('username') or self.username} انجام شد.")
            return True
        log_out(f"[ERR] خطا در لاگین: کد {login_res['code']} | پاسخ: {(login_res.get('raw') or '')[:180]}")
        return False

    def publish_post(self, caption: str, media_path: Path = None, media_type: str = None) -> tuple:
        media_ids = []

        if media_path and media_type:
            file_size = media_path.stat().st_size
            ext = media_path.suffix.lower() or (".mp4" if media_type == "video" else ".jpg")
            default_mime = "video/mp4" if media_type == "video" else "image/jpeg"
            mime_type = mimetypes.guess_type(str(media_path))[0] or default_mime
            if not mime_type.startswith(f"{media_type}/"):
                mime_type = default_mime

            presign_payload = {
                "file_name": f"news_{int(time.time())}{ext}",
                "mime_type": mime_type,
                "media_type": media_type,
                "size": file_size,
            }

            while True:
                pre_res = self.call_api("/media/presign/", "POST", presign_payload)
                if is_throttled_response(pre_res):
                    wait_sec = extract_throttle_seconds(pre_res)
                    if wait_sec > 300:
                        return "throttled", f"Throttle {wait_sec}s in presign"
                    time.sleep(wait_sec)
                    continue
                if pre_res["code"] == 401:
                    self.ensure_login(force=True)
                    continue
                break

            raw_pre = (pre_res.get("raw") or "")[:200]
            if pre_res["code"] in (400, 413, 415, 422):
                return "reject", f"Presign HTTP {pre_res['code']}: {raw_pre}"
            if pre_res["code"] not in (200, 201) or not isinstance(pre_res.get("data"), dict):
                return "retry", f"Presign HTTP {pre_res['code']}: {raw_pre}"

            pre_data = pre_res["data"]
            upload_url = pre_data.get("upload_url") or pre_data.get("presigned_url") or pre_data.get("url")
            media_id = str(pre_data.get("media_id") or pre_data.get("id") or "")
            if not upload_url or not media_id:
                return "retry", "Invalid presign response"

            log_out(f"[UPLOAD] آپلود {media_type} ({round(file_size / (1024 * 1024), 2)} MB)...")
            put_ok, put_msg = self.put_presigned_file(upload_url, media_path, mime_type=mime_type)
            if not put_ok:
                return "retry", put_msg

            while True:
                conf_res = self.call_api(f"/media/{media_id}/confirm/", "PATCH", {})
                if is_throttled_response(conf_res):
                    wait_sec = extract_throttle_seconds(conf_res)
                    if wait_sec > 300:
                        return "throttled", f"Throttle {wait_sec}s in confirm"
                    time.sleep(wait_sec)
                    continue
                if conf_res["code"] == 401:
                    self.ensure_login(force=True)
                    continue
                break

            raw_conf = (conf_res.get("raw") or "")[:200]
            if conf_res["code"] in (400, 413, 415, 422):
                return "reject", f"Confirm HTTP {conf_res['code']}: {raw_conf}"
            if conf_res["code"] not in (200, 201, 204):
                return "retry", f"Confirm HTTP {conf_res['code']}: {raw_conf}"

            media_ids = [media_id]

        post_payload = {
            "dot_type": "dot",
            "content": caption,
            "reply_permission": "everyone",
        }
        if media_ids:
            post_payload["media_ids"] = media_ids

        for attempt in range(3):
            while True:
                post_res = self.call_api("/dots/", "POST", post_payload)
                if is_throttled_response(post_res):
                    wait_sec = extract_throttle_seconds(post_res)
                    if wait_sec > 300:
                        return "throttled", f"Throttle {wait_sec}s in publish"
                    time.sleep(wait_sec)
                    continue
                if post_res["code"] == 401:
                    self.ensure_login(force=True)
                    continue
                break

            if post_res["code"] in (200, 201):
                post_id = (post_res.get("data") or {}).get("id") or "-"
                log_out(f"[OK] خبر منتشر شد! (Post ID: {post_id})")
                return "ok", str(post_id)

            raw_post = (post_res.get("raw") or "")[:200]
            if post_res["code"] == 400 and any(k in raw_post.lower() for k in ("process", "ready", "pending")) and attempt < 2:
                time.sleep(6)
                continue
            if post_res["code"] in (400, 422):
                return "reject", f"Post HTTP {post_res['code']}: {raw_post}"
            return "retry", f"Post HTTP {post_res['code']}: {raw_post}"

        return "retry", "Max attempts reached"


def fetch_news_from_telegram(channel: str, save_dir: Path, max_needed: int, sent_hashes: set, sent_urls: set) -> list:
    url = f"https://t.me/s/{channel}"
    log_out(f"[TG] در حال بررسی کانال خبری @{channel} ...")
    results = []

    try:
        resp = requests.get(url, headers={"User-Agent": USER_AGENT}, timeout=30)
        resp.raise_for_status()
    except Exception as e:
        log_out(f"[ERR] خطا در باز کردن کانال @{channel}: {e}")
        return results

    soup = BeautifulSoup(resp.text, "html.parser")
    messages = soup.select("div.tgme_widget_message")
    if not messages:
        log_out(f"[WARN] پیامی در کانال @{channel} پیدا نشد.")
        return results

    for msg in reversed(messages):
        if len(results) >= max_needed:
            break

        post_id = (msg.get("data-post") or "").strip()
        if not post_id or post_id in sent_urls:
            continue

        text_el = msg.select_one("div.tgme_widget_message_text")
        if text_el:
            for br in text_el.find_all("br"):
                br.replace_with("\n")
            raw_caption = text_el.get_text("", strip=False).strip()
        else:
            raw_caption = ""

        video_tag = msg.find("video")
        photo_wrap = msg.select_one("a.tgme_widget_message_photo_wrap")

        media_path = None
        media_type = None
        safe_id = post_id.replace("/", "_")

        if video_tag and video_tag.get("src"):
            vurl = video_tag["src"].strip()
            fpath = save_dir / f"tg_{safe_id}.mp4"
            try:
                with requests.get(vurl, headers={"User-Agent": USER_AGENT}, stream=True, timeout=60) as r:
                    r.raise_for_status()
                    with open(fpath, "wb") as f:
                        for chunk in r.iter_content(chunk_size=32768):
                            if chunk:
                                f.write(chunk)
                if fpath.stat().st_size >= 10000:
                    media_path = fpath
                    media_type = "video"
                else:
                    fpath.unlink(missing_ok=True)
            except Exception as e:
                log_out(f"[WARN] خطا در دانلود ویدیو {post_id}: {e}")
                fpath.unlink(missing_ok=True)

        elif photo_wrap and photo_wrap.get("style"):
            m = re.search(r"url\(['\"]?(https?://[^'\")]+)['\"]?\)", photo_wrap["style"])
            if m:
                img_url = m.group(1)
                fpath = save_dir / f"tg_{safe_id}.jpg"
                try:
                    with requests.get(img_url, headers={"User-Agent": USER_AGENT}, stream=True, timeout=40) as r:
                        r.raise_for_status()
                        with open(fpath, "wb") as f:
                            for chunk in r.iter_content(chunk_size=32768):
                                if chunk:
                                    f.write(chunk)
                    if fpath.stat().st_size >= 2000:
                        media_path = fpath
                        media_type = "image"
                    else:
                        fpath.unlink(missing_ok=True)
                except Exception as e:
                    log_out(f"[WARN] خطا در دانلود عکس {post_id}: {e}")
                    fpath.unlink(missing_ok=True)

        if not media_path and not raw_caption:
            continue

        item_hash = file_sha256(media_path) if media_path else text_sha256(raw_caption)
        if item_hash in sent_hashes:
            if media_path:
                media_path.unlink(missing_ok=True)
            continue

        results.append((media_path, media_type, item_hash, post_id, raw_caption))
        log_out(f"[FETCH] خبر آماده شد ({len(results)}/{max_needed}): {post_id} | نوع: {media_type or 'text'}")

    return results


def main() -> None:
    cfg = load_json(CONFIG_FILE, {})
    history = load_json(HISTORY_FILE, {"hashes": [], "urls": []})
    sent_hashes = set(history.get("hashes", []))
    sent_urls = set(history.get("urls", []))

    mydot_user = os.environ.get("MYDOT_USER", "").strip()
    mydot_pass = os.environ.get("MYDOT_PASS", "").strip()
    if not mydot_user or not mydot_pass:
        log_out("[ERR] MYDOT_USER و MYDOT_PASS تنظیم نشده‌اند!")
        sys.exit(1)

    override_page = os.environ.get("OVERRIDE_PAGE", "").strip()
    raw_channels = [override_page] if override_page else list(cfg.get("telegram_channels", []))
    channels = [clean_channel_name(c) for c in raw_channels if clean_channel_name(c)]
    if not channels:
        log_out("[ERR] هیچ کانال تلگرام معتبری تعریف نشده است.")
        sys.exit(1)

    max_per_run = int(os.environ.get("OVERRIDE_MAX_POSTS") or cfg.get("max_posts_per_run", 10))
    min_delay = float(cfg.get("min_post_delay", 10))
    max_delay = float(cfg.get("max_post_delay", 20))
    remove_terms = cfg.get("remove_terms", ["@kh_mx", "t.me/kh_mx"])
    footer = cfg.get("footer", "حمایت از دوستان:\n#کمدی #عروس")

    mydot = MyDotSession(mydot_user, mydot_pass, COOKIE_FILE)
    if not mydot.ensure_login():
        sys.exit(1)

    total_published = 0

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        for ch in channels:
            if total_published >= max_per_run:
                break
            needed = max_per_run - total_published
            ch_dir = tmp_dir / ch
            ch_dir.mkdir(exist_ok=True)

            posts = fetch_news_from_telegram(ch, ch_dir, needed, sent_hashes, sent_urls)
            for media_path, media_type, item_hash, post_id, raw_caption in posts:
                if total_published >= max_per_run:
                    break
                final_caption = build_clean_caption(raw_caption, remove_terms, footer)
                status, detail = mydot.publish_post(final_caption, media_path=media_path, media_type=media_type)
                if status == "ok":
                    total_published += 1
                    sent_hashes.add(item_hash)
                    sent_urls.add(post_id)
                    save_json(HISTORY_FILE, {
                        "hashes": sorted(sent_hashes)[-3000:],
                        "urls": sorted(sent_urls)[-3000:],
                    })
                    if media_path:
                        media_path.unlink(missing_ok=True)
                    if total_published < max_per_run:
                        delay = round(random.uniform(min_delay, max_delay), 1)
                        log_out(f"[WAIT] مکث تا خبر بعدی: {delay} ثانیه...")
                        time.sleep(delay)
                elif status == "reject":
                    log_out(f"[REJECT] پست رد شد: {detail}")
                    sent_hashes.add(item_hash)
                    sent_urls.add(post_id)
                    save_json(HISTORY_FILE, {
                        "hashes": sorted(sent_hashes)[-3000:],
                        "urls": sorted(sent_urls)[-3000:],
                    })
                    if media_path:
                        media_path.unlink(missing_ok=True)
                elif status == "throttled":
                    log_out(f"[LIMIT] محدودیت مای‌دات ({detail})؛ توقف این نوبت.")
                    save_json(HISTORY_FILE, {
                        "hashes": sorted(sent_hashes)[-3000:],
                        "urls": sorted(sent_urls)[-3000:],
                    })
                    return
                else:
                    log_out(f"[WARN] خطای موقت ({detail})؛ رفتن به خبر بعدی.")
                    if media_path:
                        media_path.unlink(missing_ok=True)

    log_out(f"[DONE] پایان نوبت | تعداد خبرهای منتشرشده در مای‌دات: {total_published}")


if __name__ == "__main__":
    main()
