"""Photo, carousel, slideshow, and thumbnail extraction engine for VD Player.

Only download media you own or have permission to download.
Private/authorized posts require the user's own session cookies stored in Cookie Vault.
"""

from __future__ import annotations

import html
import http.cookiejar
import ipaddress
import json
import os
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, List, Optional, Tuple

try:
    import certifi

    _CERTIFI_CA = certifi.where()
    if _CERTIFI_CA and os.path.isfile(_CERTIFI_CA):
        os.environ.setdefault("SSL_CERT_FILE", _CERTIFI_CA)
        os.environ.setdefault("REQUESTS_CA_BUNDLE", _CERTIFI_CA)
        os.environ.setdefault("CURL_CA_BUNDLE", _CERTIFI_CA)
    else:
        _CERTIFI_CA = None
except Exception:
    _CERTIFI_CA = None


def _build_ssl_context() -> ssl.SSLContext:
    """Create a verified TLS context using certifi's CA bundle (required inside Android Chaquopy)."""
    try:
        if _CERTIFI_CA and os.path.isfile(_CERTIFI_CA):
            return ssl.create_default_context(cafile=_CERTIFI_CA)
    except Exception:
        pass
    return ssl.create_default_context()


DESKTOP_CHROME_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)
MOBILE_ANDROID_UA = (
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36"
)
CRAWLER_UA = "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)"

MIME_TO_EXT = {
    "image/jpeg": "jpg",
    "image/jpg": "jpg",
    "image/png": "png",
    "image/webp": "webp",
    "image/gif": "gif",
    "image/avif": "avif",
    "video/mp4": "mp4",
    "video/webm": "webm",
    "audio/mpeg": "mp3",
    "audio/mp4": "m4a",
}

_BLOCKED_HOSTNAMES = {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}


def _decode_json_url(raw: str) -> str:
    """Double-pass unescape for JSON/HTML-escaped CDN URLs."""
    if not raw:
        return ""
    text = str(raw).strip()
    for _ in range(2):
        text = text.replace("\\\\/", "/").replace("\\/", "/")
        text = (
            text.replace("\\\\u0026", "&")
            .replace("\\u0026", "&")
            .replace("\\u003d", "=")
            .replace("\\u003D", "=")
            .replace("\\u0025", "%")
            .replace("\\u002f", "/")
            .replace("\\u002F", "/")
            .replace("\\x26", "&")
            .replace("\\x3d", "=")
        )
        text = html.unescape(text)
    if text.startswith("//"):
        text = "https:" + text
    return text.strip()


def _is_forbidden_ip(ip_obj: ipaddress._BaseAddress) -> bool:
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_safe_url(url: str, resolve_dns: bool = False) -> Tuple[bool, str]:
    """Validate http/https URL and block localhost/loopback/private/link-local/reserved hosts."""
    if not url or not isinstance(url, str):
        return False, "Empty URL"
    candidate = url.strip()
    try:
        parsed = urllib.parse.urlparse(candidate)
    except Exception:
        return False, "Malformed URL"
    if parsed.scheme.lower() not in ("http", "https"):
        return False, "Only http and https URLs are allowed"
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False, "Missing hostname"
    if host in _BLOCKED_HOSTNAMES or host.endswith(".local") or host.endswith(".internal"):
        return False, "Blocked local hostname"
    try:
        ip_obj = ipaddress.ip_address(host)
        if _is_forbidden_ip(ip_obj):
            return False, "Blocked non-public IP address"
        return True, ""
    except ValueError:
        pass
    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, None)
            for info in infos:
                addr = info[4][0]
                try:
                    if _is_forbidden_ip(ipaddress.ip_address(addr)):
                        return False, "Hostname resolves to blocked IP address"
                except ValueError:
                    continue
        except Exception:
            pass
    return True, ""


def _load_cookies(cookie_file: Optional[str]) -> http.cookiejar.CookieJar:
    """Tolerant Netscape cookie loader supporting headerless lines and #HttpOnly_ prefixes."""
    jar = http.cookiejar.CookieJar()
    if not cookie_file or not os.path.isfile(cookie_file):
        return jar
    try:
        with open(cookie_file, "r", encoding="utf-8", errors="ignore") as f:
            for raw_line in f:
                line = raw_line.strip()
                if not line:
                    continue
                if line.startswith("#HttpOnly_"):
                    line = line[len("#HttpOnly_"):]
                elif line.startswith("#"):
                    continue
                parts = line.split("\t")
                if len(parts) < 7:
                    continue
                domain, _flag, path, secure_str, expires_str, name, value = parts[:7]
                domain = domain.strip()
                name = name.strip()
                if not domain or not name:
                    continue
                try:
                    expires = int(float(expires_str.strip())) if expires_str.strip() else 0
                except ValueError:
                    expires = 0
                secure = secure_str.strip().upper() == "TRUE"
                domain_specified = domain.startswith(".")
                cookie = http.cookiejar.Cookie(
                    version=0,
                    name=name,
                    value=value,
                    port=None,
                    port_specified=False,
                    domain=domain,
                    domain_specified=domain_specified,
                    domain_initial_dot=domain_specified,
                    path=path.strip() or "/",
                    path_specified=True,
                    secure=secure,
                    expires=expires if expires > 0 else None,
                    discard=(expires == 0),
                    comment=None,
                    comment_url=None,
                    rest={},
                    rfc2109=False,
                )
                try:
                    jar.set_cookie(cookie)
                except Exception:
                    continue
    except Exception:
        return jar
    return jar


def _domain_matches(host: str, cookie_domain: str) -> bool:
    h = host.lower().strip(".")
    d = cookie_domain.lower().strip(".")
    return bool(h and d and (h == d or h.endswith("." + d)))


def _cookie_header_for_url(url: str, jar: http.cookiejar.CookieJar) -> str:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() != "https":
        return ""
    host = (parsed.hostname or "").lower()
    path = parsed.path or "/"
    pairs = []
    for c in jar:
        if _domain_matches(host, c.domain) and path.startswith(c.path or "/"):
            pairs.append(f"{c.name}={c.value}")
    return "; ".join(pairs)


def _infer_referer(url: str) -> str:
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    if any(k in host for k in ("fbcdn.net", "fbsbx.com", "facebook.com", "fb.watch")):
        return "https://www.facebook.com/"
    if any(k in host for k in ("cdninstagram.com", "instagram.com", "instagr.am")):
        return "https://www.instagram.com/"
    if any(k in host for k in ("tiktokcdn", "tiktok.com", "byteoversea", "ibytedtos")):
        return "https://www.tiktok.com/"
    if any(k in host for k in ("ytimg.com", "youtube.com", "youtu.be", "googlevideo.com")):
        return "https://www.youtube.com/"
    return ""


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, jar: http.cookiejar.CookieJar):
        super().__init__()
        self._jar = jar

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        abs_url = urllib.parse.urljoin(req.full_url, newurl)
        ok, reason = validate_safe_url(abs_url, resolve_dns=True)
        if not ok:
            raise urllib.error.URLError(f"Redirect blocked: {reason}")
        new_req = super().redirect_request(req, fp, code, msg, headers, abs_url)
        if new_req is None:
            return None
        new_req.headers.pop("Cookie", None)
        new_req.unredirected_hdrs.pop("Cookie", None)
        ch = _cookie_header_for_url(abs_url, self._jar)
        if ch:
            new_req.add_header("Cookie", ch)
        return new_req


def _build_opener(jar: http.cookiejar.CookieJar) -> urllib.request.OpenerDirector:
    ssl_ctx = _build_ssl_context()
    return urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ssl_ctx),
        _SafeRedirectHandler(jar),
    )


def _fetch_text(
    url: str,
    user_agent: str = DESKTOP_CHROME_UA,
    cookie_file: Optional[str] = None,
    referer: Optional[str] = None,
    timeout: int = 20,
) -> Tuple[int, str, str]:
    ok, reason = validate_safe_url(url, resolve_dns=True)
    if not ok:
        raise ValueError(reason)
    jar = _load_cookies(cookie_file)
    opener = _build_opener(jar)
    headers = {
        "User-Agent": user_agent,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    }
    if referer:
        headers["Referer"] = referer
    ch = _cookie_header_for_url(url, jar)
    if ch:
        headers["Cookie"] = ch
    req = urllib.request.Request(url, headers=headers, method="GET")
    with opener.open(req, timeout=timeout) as resp:
        final_url = resp.geturl()
        body = resp.read(4 * 1024 * 1024).decode("utf-8", errors="ignore")
        return resp.status, body, final_url


def _head_exists(url: str, timeout: int = 8) -> bool:
    ok, _ = validate_safe_url(url, resolve_dns=False)
    if not ok:
        return False
    opener = _build_opener(http.cookiejar.CookieJar())
    req = urllib.request.Request(url, headers={"User-Agent": DESKTOP_CHROME_UA}, method="HEAD")
    try:
        with opener.open(req, timeout=timeout) as resp:
            return 200 <= resp.status < 300
    except Exception:
        return False


def _extract_youtube_id(url: str) -> Optional[str]:
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    if "youtu.be" in host:
        vid = parsed.path.strip("/").split("/")[0]
        return vid if re.fullmatch(r"[A-Za-z0-9_-]{11}", vid) else None
    if "youtube.com" in host or "youtube-nocookie.com" in host:
        qs = urllib.parse.parse_qs(parsed.query)
        if "v" in qs and re.fullmatch(r"[A-Za-z0-9_-]{11}", qs["v"][0]):
            return qs["v"][0]
        m = re.search(r"/(?:shorts|embed|live)/([A-Za-z0-9_-]{11})", parsed.path)
        if m:
            return m.group(1)
    return None


def _extract_html_title(page_html: str, fallback: str) -> str:
    for pat in (
        r'<meta[^>]+property=["\']og:title["\'][^>]+content=["\']([^"\']+)["\']',
        r'<meta[^>]+content=["\']([^"\']+)["\'][^>]+property=["\']og:title["\']',
        r'<title[^>]*>(.*?)</title>',
    ):
        m = re.search(pat, page_html, flags=re.IGNORECASE | re.DOTALL)
        if m:
            t = re.sub(r"\s+", " ", html.unescape(m.group(1))).strip()
            if t:
                return t[:100]
    return fallback


def _extract_meta_videos_and_audios(page_html: str, base_url: str) -> Tuple[List[Dict], List[Dict]]:
    videos: List[Dict] = []
    audios: List[Dict] = []
    seen_v = set()
    seen_a = set()

    def add_video(raw: str, label: str):
        u = _decode_json_url(raw)
        if not u:
            return
        if not u.startswith(("http://", "https://")):
            u = urllib.parse.urljoin(base_url, u)
        ok, _ = validate_safe_url(u, resolve_dns=False)
        if not ok or u in seen_v:
            return
        seen_v.add(u)
        videos.append({"url": u, "title": label, "ext": "mp4"})

    def add_audio(raw: str, label: str):
        u = _decode_json_url(raw)
        if not u:
            return
        if not u.startswith(("http://", "https://")):
            u = urllib.parse.urljoin(base_url, u)
        ok, _ = validate_safe_url(u, resolve_dns=False)
        if not ok or u in seen_a:
            return
        seen_a.add(u)
        audios.append({"url": u, "title": label, "ext": "mp3"})

    for pat in (
        r'<meta[^>]+property=["\']og:video(?::secure_url|:url)?["\'][^>]+content=["\']([^"\']+)["\']',
        r'<meta[^>]+content=["\']([^"\']+)["\'][^>]+property=["\']og:video(?::secure_url|:url)?["\']',
        r'<video[^>]+src=["\']([^"\']+)["\']',
        r'<source[^>]+src=["\']([^"\']+\.(?:mp4|webm|m4v)(?:\?[^"\']*)?)["\']',
    ):
        for m in re.finditer(pat, page_html, flags=re.IGNORECASE):
            cand = m.group(1)
            if ".m3u8" not in cand.lower():
                add_video(cand, "Video")

    for pat in (
        r'<audio[^>]+src=["\']([^"\']+)["\']',
        r'<source[^>]+src=["\']([^"\']+\.(?:mp3|m4a|aac|ogg)(?:\?[^"\']*)?)["\']',
    ):
        for m in re.finditer(pat, page_html, flags=re.IGNORECASE):
            add_audio(m.group(1), "Audio")

    return videos, audios


def _extract_meta_images(page_html: str, base_url: str) -> List[Dict]:
    items: List[Dict] = []
    seen = set()

    def add_item(raw_url: str, title: str, width: int = 0, height: int = 0, media_type: str = "image"):
        u = _decode_json_url(raw_url)
        if not u:
            return
        if not u.startswith(("http://", "https://")):
            u = urllib.parse.urljoin(base_url, u)
        low = u.lower()
        if any(skip in low for skip in (".svg", "sprite", "favicon", "1x1", "pixel.gif", "blank.png")):
            return
        ok, _ = validate_safe_url(u, resolve_dns=False)
        if not ok or u in seen:
            return
        seen.add(u)
        items.append({
            "url": u,
            "title": title,
            "width": width,
            "height": height,
            "type": media_type,
        })

    for pattern in (
        r'<meta[^>]+property=["\']og:image(?::secure_url)?["\'][^>]+content=["\']([^"\']+)["\']',
        r'<meta[^>]+content=["\']([^"\']+)["\'][^>]+property=["\']og:image(?::secure_url)?["\']',
        r'<meta[^>]+name=["\']twitter:image(?::src)?["\'][^>]+content=["\']([^"\']+)["\']',
        r'<meta[^>]+content=["\']([^"\']+)["\'][^>]+name=["\']twitter:image(?::src)?["\']',
    ):
        for m in re.finditer(pattern, page_html, flags=re.IGNORECASE):
            add_item(m.group(1), "Cover Image")

    # Pick highest-width srcset candidate per <img>, plus fallback src/data-src
    for img_tag in re.finditer(r'<img\b[^>]*>', page_html, flags=re.IGNORECASE):
        tag = img_tag.group(0)
        srcset_m = re.search(r'srcset=["\']([^"\']+)["\']', tag, flags=re.IGNORECASE)
        if srcset_m:
            best_u, best_w = "", -1
            for cand in srcset_m.group(1).split(","):
                parts = cand.strip().split()
                if not parts:
                    continue
                cu = parts[0]
                cw = 0
                if len(parts) > 1 and parts[1].endswith("w"):
                    try:
                        cw = int(parts[1][:-1])
                    except ValueError:
                        cw = 0
                if cw > best_w:
                    best_w, best_u = cw, cu
            if best_u:
                add_item(best_u, "Web Image", width=max(best_w, 0))
                continue
        src_m = re.search(r'(?:data-src|src)=["\'](https?://[^"\']+)["\']', tag, flags=re.IGNORECASE)
        if src_m:
            add_item(src_m.group(1), "Web Image")
    return items


def _extract_youtube_items(url: str) -> Dict:
    vid = _extract_youtube_id(url)
    items: List[Dict] = []
    title = f"YouTube {vid}" if vid else "YouTube Media"
    if vid:
        try:
            oembed_url = f"https://www.youtube.com/oembed?url=https://www.youtube.com/watch?v={vid}&format=json"
            _, body, _ = _fetch_text(oembed_url, timeout=10)
            data = json.loads(body)
            if isinstance(data.get("title"), str) and data["title"].strip():
                title = data["title"].strip()[:100]
        except Exception:
            pass
        for name, w, h in (
            ("maxresdefault.jpg", 1280, 720),
            ("sddefault.jpg", 640, 480),
            ("hqdefault.jpg", 480, 360),
        ):
            u = f"https://i.ytimg.com/vi/{vid}/{name}"
            if _head_exists(u):
                items.append({"url": u, "title": f"YouTube Thumbnail ({w}x{h})", "width": w, "height": h, "type": "image"})
    return {"title": title, "items": items, "audios": [], "videos": [], "notes": None}


def _extract_tiktok_items(url: str, cookie_file: Optional[str]) -> Dict:
    items: List[Dict] = []
    audios: List[Dict] = []
    videos: List[Dict] = []
    title = "TikTok Media"
    body = ""
    for ua in (DESKTOP_CHROME_UA, MOBILE_ANDROID_UA):
        try:
            _, body, _ = _fetch_text(url, user_agent=ua, cookie_file=cookie_file, referer="https://www.tiktok.com/")
            if body:
                break
        except Exception:
            continue
    seen_img = set()

    def walk_json(obj):
        nonlocal title
        if isinstance(obj, dict):
            desc = obj.get("desc")
            if isinstance(desc, str) and desc.strip() and title == "TikTok Media":
                title = desc.strip()[:100]
            img_post = obj.get("imagePost")
            if isinstance(img_post, dict):
                for idx, slide in enumerate(img_post.get("images") or [], start=1):
                    if not isinstance(slide, dict):
                        continue
                    url_list = (slide.get("imageURL") or {}).get("urlList") or []
                    if url_list:
                        u = _decode_json_url(url_list[0])
                        if u and u not in seen_img:
                            seen_img.add(u)
                            items.append({
                                "url": u,
                                "title": f"Slide {idx}",
                                "width": int(slide.get("imageWidth") or 0),
                                "height": int(slide.get("imageHeight") or 0),
                                "type": "image",
                            })
            music = obj.get("music")
            if isinstance(music, dict) and isinstance(music.get("playUrl"), str):
                mu = _decode_json_url(music["playUrl"])
                if mu:
                    audios.append({"url": mu, "title": str(music.get("title") or "Background Audio"), "ext": "mp3"})
            video = obj.get("video")
            if isinstance(video, dict):
                cover = video.get("originCover") or video.get("cover")
                if isinstance(cover, str):
                    cu = _decode_json_url(cover)
                    if cu and cu not in seen_img:
                        seen_img.add(cu)
                        items.append({"url": cu, "title": "Video Cover", "width": 0, "height": 0, "type": "image"})
                play_addr = video.get("playAddr")
                if isinstance(play_addr, str) and play_addr.startswith("http"):
                    videos.append({"url": _decode_json_url(play_addr), "title": "TikTok Video", "ext": "mp4"})
            for v in obj.values():
                walk_json(v)
        elif isinstance(obj, list):
            for el in obj:
                walk_json(el)

    for script_id in ("__UNIVERSAL_DATA_FOR_REHYDRATION__", "SIGI_STATE"):
        m = re.search(rf'<script[^>]+id=["\']{script_id}["\'][^>]*>(.*?)</script>', body, flags=re.S | re.I)
        if m:
            try:
                walk_json(json.loads(m.group(1)))
            except Exception:
                continue

    if not items:
        items.extend(_extract_meta_images(body, url))
    if not videos:
        mv, ma = _extract_meta_videos_and_audios(body, url)
        videos.extend(mv)
        if not audios:
            audios.extend(ma)

    return {"title": _extract_html_title(body, title) if title == "TikTok Media" else title, "items": items, "audios": audios, "videos": videos, "notes": None}


def _dedupe_best_res(items: List[Dict]) -> List[Dict]:
    by_key: Dict[str, Dict] = {}
    for item in items:
        u = item.get("url", "")
        if not u:
            continue
        parsed = urllib.parse.urlparse(u)
        key = f"{parsed.hostname}{parsed.path}".lower()
        score = int(item.get("width") or 0) * int(item.get("height") or 0)
        prev = by_key.get(key)
        if prev is None or score > (int(prev.get("width") or 0) * int(prev.get("height") or 0)):
            by_key[key] = item
    return list(by_key.values())


def _extract_instagram_items(url: str, cookie_file: Optional[str]) -> Dict:
    items: List[Dict] = []
    videos: List[Dict] = []
    title = "Instagram Media"
    notes = None

    m = re.search(r"/(p|reel|tv)/([A-Za-z0-9_-]+)", urllib.parse.urlparse(url).path)
    probe_urls: List[Tuple[str, str]] = []
    if m:
        kind, code = m.group(1), m.group(2)
        probe_urls.append((f"https://www.instagram.com/{kind}/{code}/embed/captioned/", DESKTOP_CHROME_UA))
    probe_urls.append((url, DESKTOP_CHROME_UA))
    probe_urls.append((url, CRAWLER_UA))

    for target, ua in probe_urls:
        try:
            _, body, _ = _fetch_text(target, user_agent=ua, cookie_file=cookie_file, referer="https://www.instagram.com/")
        except Exception:
            continue
        title = _extract_html_title(body, title)
        for pat in (
            r'"display_url"\s*:\s*"([^"]+)"',
            r'"url"\s*:\s*"(https?:\\?/\\?/[^"]*cdninstagram\.com[^"]+)"',
            r'class=["\']EmbeddedMediaImage["\'][^>]+src=["\']([^"\']+)["\']',
        ):
            for match in re.finditer(pat, body, flags=re.I):
                u = _decode_json_url(match.group(1))
                if not u or ".mp4" in u.lower():
                    continue
                items.append({"url": u, "title": "Instagram Photo", "width": 0, "height": 0, "type": "image"})
        for match in re.finditer(r'"video_url"\s*:\s*"([^"]+)"', body, flags=re.I):
            vu = _decode_json_url(match.group(1))
            if vu.startswith("http"):
                videos.append({"url": vu, "title": "Instagram Video", "ext": "mp4"})
        items.extend(_extract_meta_images(body, target))
        mv, _ = _extract_meta_videos_and_audios(body, target)
        videos.extend(mv)
        if items or videos:
            break

    deduped = _dedupe_best_res(items)
    if not deduped and not videos:
        notes = "Instagram may require signing in via Cookie Vault for this post."
    return {"title": title, "items": deduped, "audios": [], "videos": videos, "notes": notes}


def _extract_facebook_items(url: str, cookie_file: Optional[str]) -> Dict:
    items: List[Dict] = []
    videos: List[Dict] = []
    title = "Facebook Media"
    notes = None

    for ua in (CRAWLER_UA, DESKTOP_CHROME_UA, MOBILE_ANDROID_UA):
        try:
            _, body, final_url = _fetch_text(url, user_agent=ua, cookie_file=cookie_file, referer="https://www.facebook.com/")
        except Exception:
            continue
        if "/login/" in final_url.lower() and not items and not videos:
            notes = "AUTH_REQUIRED: This Facebook post requires signing in via Cookie Vault."

        title = _extract_html_title(body, title)
        for pat in (
            r'"(?:photo_image|image)"\s*:\s*\{[^{}]*"uri"\s*:\s*"([^"]+)"',
            r'"(https?:\\?/\\?/scontent[^"]*fbcdn\.net[^"]+)"',
        ):
            for match in re.finditer(pat, body, flags=re.I):
                u = _decode_json_url(match.group(1))
                if not u or ".mp4" in u.lower():
                    continue
                items.append({"url": u, "title": "Facebook Photo", "width": 0, "height": 0, "type": "image"})

        for vpat, label in (
            (r'"browser_native_hd_url"\s*:\s*"([^"]+)"', "HD Video"),
            (r'"playable_url_quality_hd"\s*:\s*"([^"]+)"', "HD Video"),
            (r'"browser_native_sd_url"\s*:\s*"([^"]+)"', "SD Video"),
            (r'"playable_url"\s*:\s*"([^"]+)"', "SD Video"),
        ):
            for match in re.finditer(vpat, body, flags=re.I):
                vu = _decode_json_url(match.group(1))
                if vu.startswith("http"):
                    videos.append({"url": vu, "title": label, "ext": "mp4"})

        items.extend(_extract_meta_images(body, final_url))
        mv, _ = _extract_meta_videos_and_audios(body, final_url)
        videos.extend(mv)
        if items or videos:
            notes = None
            break

    return {"title": title, "items": _dedupe_best_res(items), "audios": [], "videos": videos, "notes": notes}


def extract_media_items(url: str, cookie_file: Optional[str] = None) -> Dict:
    """Extract photo carousel, slideshow, cover thumbnails, and embedded videos for a URL."""
    ok, reason = validate_safe_url(url, resolve_dns=True)
    if not ok:
        return {"ok": False, "error": f"INVALID_URL: {reason}", "items": [], "videos": [], "audios": []}
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    try:
        if any(h in host for h in ("youtube.com", "youtu.be", "youtube-nocookie.com")):
            data = _extract_youtube_items(url)
        elif "tiktok.com" in host:
            data = _extract_tiktok_items(url, cookie_file)
        elif any(h in host for h in ("instagram.com", "instagr.am")):
            data = _extract_instagram_items(url, cookie_file)
        elif any(h in host for h in ("facebook.com", "fb.watch", "fb.com")):
            data = _extract_facebook_items(url, cookie_file)
        else:
            _, body, final_url = _fetch_text(url, cookie_file=cookie_file)
            videos, audios = _extract_meta_videos_and_audios(body, final_url)
            data = {
                "title": _extract_html_title(body, "Web Media"),
                "items": _extract_meta_images(body, final_url),
                "videos": videos,
                "audios": audios,
                "notes": None,
            }
        data["ok"] = True
        return data
    except Exception as exc:
        return {"ok": False, "error": str(exc), "items": [], "videos": [], "audios": []}


def download_binary_url(
    url: str,
    out_path: str,
    referer: Optional[str] = None,
    cookie_file: Optional[str] = None,
    timeout: int = 25,
) -> str:
    """3-profile fallback binary downloader with verified certifi TLS for social CDN media."""
    clean_url = _decode_json_url(url)
    ok, reason = validate_safe_url(clean_url, resolve_dns=True)
    if not ok:
        return json.dumps({"ok": False, "error": f"INVALID_URL: {reason}"})

    jar = _load_cookies(cookie_file)
    host = (urllib.parse.urlparse(clean_url).hostname or "").lower()
    eff_referer = referer or _infer_referer(clean_url)

    profiles = [
        ("BROWSER_WITH_REFERER", DESKTOP_CHROME_UA, "*/*", eff_referer),
        ("MOBILE_WITH_REFERER", MOBILE_ANDROID_UA, "*/*", eff_referer),
        ("DESKTOP_NO_REFERER", DESKTOP_CHROME_UA, "*/*", ""),
    ]
    if any(k in host for k in ("fbcdn", "fbsbx", "instagram", "cdninstagram")):
        profiles.append(("CRAWLER_SOCIAL", CRAWLER_UA, "*/*", ""))

    last_err = "Download failed"
    parent = os.path.dirname(out_path)
    if parent:
        os.makedirs(parent, exist_ok=True)

    for _, ua, accept, ref in profiles:
        try:
            opener = _build_opener(jar)
            headers = {
                "User-Agent": ua,
                "Accept": accept,
                "Accept-Language": "en-US,en;q=0.9",
            }
            if ref:
                headers["Referer"] = ref
            ch = _cookie_header_for_url(clean_url, jar)
            if ch:
                headers["Cookie"] = ch
            req = urllib.request.Request(clean_url, headers=headers, method="GET")
            with opener.open(req, timeout=timeout) as resp:
                ctype = (resp.headers.get("Content-Type") or "").split(";")[0].strip().lower()
                if ctype.startswith("text/html"):
                    last_err = "Server returned HTML instead of media"
                    continue
                ext = MIME_TO_EXT.get(ctype, "jpg" if "image" in ctype else "mp4")
                bytes_written = 0
                with open(out_path, "wb") as f:
                    while True:
                        chunk = resp.read(64 * 1024)
                        if not chunk:
                            break
                        f.write(chunk)
                        bytes_written += len(chunk)
                if bytes_written > 0:
                    return json.dumps({
                        "ok": True,
                        "filePath": out_path,
                        "bytesWritten": bytes_written,
                        "contentType": ctype or "application/octet-stream",
                        "ext": ext,
                    })
                last_err = "Empty file response"
        except Exception as exc:
            last_err = str(exc)
            continue

    return json.dumps({"ok": False, "error": last_err})
