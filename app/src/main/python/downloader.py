"""Built-in Chaquopy + yt-dlp + certifi download engine for VD Player.

Only download media you own or have permission to download.
DRM-protected, paid, or private streams without user authorization are unsupported.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import time
import urllib.parse
from typing import Any, Dict, List, Optional

try:
    import certifi

    _ca = certifi.where()
    if _ca and os.path.isfile(_ca):
        os.environ["SSL_CERT_FILE"] = _ca
        os.environ["REQUESTS_CA_BUNDLE"] = _ca
        os.environ["CURL_CA_BUNDLE"] = _ca
except Exception:
    pass

# Ensure yt-dlp never attempts writing to read-only '/' on Android
os.environ.setdefault("XDG_CACHE_HOME", tempfile.gettempdir())

try:
    import yt_dlp
except Exception:  # pragma: no cover - allows pure unit tests without yt-dlp installed
    yt_dlp = None  # type: ignore

import media_images

DESKTOP_USER_AGENT = media_images.DESKTOP_CHROME_UA
PROGRESSIVE_FALLBACK_SELECTOR = (
    "best[ext=mp4][vcodec!=none][acodec!=none][protocol^=http]/"
    "best[vcodec!=none][acodec!=none][protocol^=http]/"
    "best[ext=mp4][vcodec!=none][acodec!=none]/"
    "best[ext=mp4]/best"
)

_SENSITIVE_QUERY_KEYS = ("token", "sig", "signature", "key", "api_key", "expires", "e", "oh", "oe")

_ERROR_PATTERNS = [
    ("DRM_PROTECTED", re.compile(r"\b(drm|widevine|fairplay|playready|encrypted|protected stream)\b", re.I)),
    ("AUTH_REQUIRED", re.compile(r"\b(401|403|login|sign\s*in|private|cookies|members?\s+only|forbidden|unauthorized|checkpoint)\b", re.I)),
    ("GEO_BLOCKED", re.compile(r"\b(geo[- ]?block|not available in your country|region[- ]?restricted|blocked in your country)\b", re.I)),
    ("RATE_LIMITED", re.compile(r"\b(429|rate[- ]?limit|too many requests|throttl)\b", re.I)),
    ("STORAGE_FULL", re.compile(r"\b(enospc|no space left|disk full|storage full|insufficient storage)\b", re.I)),
    (
        "FORMAT_UNAVAILABLE",
        re.compile(
            r"\b(400|404|410|bad request|format unavailable|requested format|no video in this post|"
            r"there is no video|no video formats|unsupported codec|mux error|post not found)\b",
            re.I,
        ),
    ),
    ("ENGINE_OUTDATED", re.compile(r"\b(nsig|signature extraction|unable to extract|extractor error|player response)\b", re.I)),
    ("NETWORK_DROP", re.compile(r"\b(timed?\s*out|connection reset|connection refused|network unreachable|temporary failure|dns|ssl)\b", re.I)),
    ("INVALID_URL", re.compile(r"\b(invalid url|unsupported url|malformed url|blocked local|blocked non-public)\b", re.I)),
]


def sanitize_filename(name: str, max_len: int = 120) -> str:
    """Strip path traversal, unsafe characters, and bound length."""
    cleaned = os.path.basename(str(name or "media")).replace("\\", "_")
    cleaned = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip(" .")
    if not cleaned:
        cleaned = "media"
    if len(cleaned) > max_len:
        stem, ext = os.path.splitext(cleaned)
        keep = max(1, max_len - len(ext))
        cleaned = stem[:keep] + ext
    return cleaned


def mask_sensitive(text: str) -> str:
    """Redact Netscape cookie values, Bearer tokens, auth cookies, JSON values, and signed params."""
    if not text:
        return ""
    s = str(text)
    s = re.sub(r"(Bearer\s+)[A-Za-z0-9._\-+/=]+", r"\1***", s, flags=re.I)
    s = re.sub(
        r"(?i)\b(cookie|authorization|sessionid|xs|c_user|sapisid|ttwid|api_key)\s*[:=]\s*([^\s;&,\"']+)",
        r"\1=***",
        s,
    )
    s = re.sub(r'("value"\s*:\s*")[^"]*(")', r"\1***\2", s, flags=re.I)
    s = re.sub(
        r"([?&]([A-Za-z0-9_]+)=)([^&#\s]+)",
        lambda m: f"{m.group(1)}***" if m.group(2).lower() in _SENSITIVE_QUERY_KEYS else m.group(0),
        s,
    )
    masked_lines = []
    for line in s.splitlines():
        parts = line.split("\t")
        if len(parts) >= 7 and not line.strip().startswith("#"):
            parts[6] = "***"
            masked_lines.append("\t".join(parts))
        else:
            masked_lines.append(line)
    return "\n".join(masked_lines)


def classify_error(raw_error: str) -> str:
    """Map raw exception text to normalized error taxonomy code."""
    text = str(raw_error or "")
    for code, pat in _ERROR_PATTERNS:
        if pat.search(text):
            return code
    return "FORMAT_UNAVAILABLE" if "no video" in text.lower() else "NETWORK_DROP"


def _is_muxer_friendly_codec(vcodec: Optional[str], acodec: Optional[str], ext: Optional[str]) -> bool:
    """Check whether video/audio codecs remux cleanly via Android MediaMuxer into MP4."""
    vc = (vcodec or "").lower()
    ac = (acodec or "").lower()
    ex = (ext or "").lower()
    v_ok = vc in ("", "none") or vc.startswith(("avc", "h264", "hev", "hvc", "h265", "mp4v"))
    a_ok = ac in ("", "none") or ac.startswith(("mp4a", "aac"))
    e_ok = ex in ("", "mp4", "m4a", "mov")
    return v_ok and a_ok and e_ok


def _best_thumbnail(info: Dict[str, Any]) -> str:
    direct = info.get("thumbnail")
    if isinstance(direct, str) and direct.startswith("https://"):
        return direct
    thumbs = info.get("thumbnails") or []
    best_u, best_score = "", -1
    for t in thumbs:
        if not isinstance(t, dict):
            continue
        u = t.get("url")
        if not isinstance(u, str) or not u.startswith(("https://", "http://")):
            continue
        score = int(t.get("width") or 0) * int(t.get("height") or 0)
        if u.startswith("https://"):
            score += 1_000_000_000
        if score > best_score:
            best_score, best_u = score, u
    return best_u


def _sort_key_for_format(item: Dict[str, Any]):
    tier = item.get("_tier", 9)
    height = int(item.get("height") or 0)
    tbr = float(item.get("tbr") or 0.0)
    return (tier, -height, -tbr)


def _build_format_list(info: Dict[str, Any]) -> List[Dict[str, Any]]:
    raw_formats = info.get("formats") or []
    out: List[Dict[str, Any]] = []
    seen = set()

    for f in raw_formats:
        if not isinstance(f, dict):
            continue
        fid = str(f.get("format_id") or "").strip()
        if not fid:
            continue
        ext = str(f.get("ext") or "mp4").lower()
        proto = str(f.get("protocol") or "").lower()
        if ext == "mhtml" or "mhtml" in proto:
            continue
        vcodec = str(f.get("vcodec") or "none").lower()
        acodec = str(f.get("acodec") or "none").lower()
        has_v = vcodec != "none"
        has_a = acodec != "none"
        height = int(f.get("height") or 0)
        abr = int(f.get("abr") or 0)
        size = int(f.get("filesize") or f.get("filesize_approx") or -1)
        direct_url = str(f.get("url") or "")
        # Prefer non-HLS direct URLs for direct fallback
        if "m3u8" in proto or ".m3u8" in direct_url.lower():
            direct_url = ""

        if has_v and has_a:
            tier = 1 if ext == "mp4" else 2
            tag = "Ready" if ext == "mp4" else ext.upper()
            quality = f"{height}p" if height > 0 else "HD"
            mime = f"video/{'mp4' if ext == 'mp4' else ext}"
            requires_merge = False
        elif has_v and not has_a:
            if _is_muxer_friendly_codec(vcodec, "none", ext):
                tier = 3
                tag = "Mux"
            else:
                tier = 4
                tag = "HD Auto"
            quality = f"{height}p" if height > 0 else "Video"
            mime = "video/mp4" if ext == "mp4" else f"video/{ext}"
            requires_merge = True
        elif has_a and not has_v:
            tier = 5
            tag = "Audio"
            quality = f"Audio {abr}kbps" if abr > 0 else "Audio"
            mime = "audio/mp4" if ext in ("m4a", "mp4") else "audio/mpeg"
            requires_merge = False
        else:
            continue

        dedupe_key = (quality, mime, requires_merge, tag)
        if dedupe_key in seen:
            continue
        seen.add(dedupe_key)

        label = f"{quality} • {tag}" if quality != "Audio" else quality
        out.append({
            "id": fid,
            "label": label,
            "quality": quality,
            "ext": ext,
            "mimeType": mime,
            "estimatedBytes": size,
            "requiresMerge": requires_merge,
            "directUrl": direct_url,
            "height": height,
            "tbr": float(f.get("tbr") or abr or 0),
            "_tier": tier,
        })

    out.sort(key=_sort_key_for_format)
    if not any(not x["requiresMerge"] and x["mimeType"].startswith("video/") for x in out):
        fallback_direct = ""
        raw_url = str(info.get("url") or "")
        if raw_url.startswith(("https://", "http://")) and ".m3u8" not in raw_url.lower():
            fallback_direct = raw_url
        out.insert(
            0,
            {
                "id": PROGRESSIVE_FALLBACK_SELECTOR,
                "label": "Auto MP4 • Ready",
                "quality": "HD",
                "ext": "mp4",
                "mimeType": "video/mp4",
                "estimatedBytes": -1,
                "requiresMerge": False,
                "directUrl": fallback_direct,
                "height": 0,
                "tbr": 0.0,
                "_tier": 1,
            },
        )
    for item in out:
        item.pop("_tier", None)
    return out


def _base_ydl_opts(
    cookie_file: Optional[str] = None,
    use_android_youtube_client: bool = False,
) -> Dict[str, Any]:
    opts: Dict[str, Any] = {
        "noplaylist": True,
        "quiet": True,
        "no_warnings": True,
        "no_color": True,
        "cachedir": False,
        "nocheckcertificate": False,
        "socket_timeout": 25,
        "retries": 4,
        "extractor_retries": 3,
        "fragment_retries": 3,
        "file_access_retries": 3,
        "http_headers": {
            "User-Agent": DESKTOP_USER_AGENT,
            "Accept-Language": "en-US,en;q=0.9",
        },
    }
    if use_android_youtube_client:
        opts["extractor_args"] = {"youtube": {"player_client": ["android", "web", "ios"]}}
    if cookie_file and os.path.isfile(cookie_file):
        opts["cookiefile"] = cookie_file
    return opts


def _extract_with_ydl(url: str, cookie_file: Optional[str]) -> Dict[str, Any]:
    is_yt = bool(media_images._extract_youtube_id(url))
    attempts = [is_yt, False] if is_yt else [False]
    last_exc: Optional[Exception] = None
    for use_yt_client in attempts:
        try:
            opts = _base_ydl_opts(cookie_file, use_android_youtube_client=use_yt_client)
            with yt_dlp.YoutubeDL(opts) as ydl:
                info = ydl.extract_info(url, download=False)
            if info:
                return info
        except Exception as exc:
            last_exc = exc
            continue
    if last_exc is not None:
        raise last_exc
    return {}


def fetch_info(url: str, cookie_file: Optional[str] = None) -> str:
    """Extract video/audio formats and gallery items as JSON string."""
    ok, reason = media_images.validate_safe_url(url, resolve_dns=True)
    if not ok:
        return json.dumps({"ok": False, "errorCode": "INVALID_URL", "error": reason})

    if yt_dlp is None:
        return _fallback_media_images(url, cookie_file, "ENGINE_OUTDATED", "yt-dlp runtime unavailable")

    try:
        info = _extract_with_ydl(url, cookie_file)
        if not info:
            return _fallback_media_images(url, cookie_file, "FORMAT_UNAVAILABLE", "No media found")
        if info.get("entries"):
            first = next((e for e in info["entries"] if e), None)
            if first:
                info = first

        title = sanitize_filename(str(info.get("title") or "VD Player Media"), max_len=120)
        thumb = _best_thumbnail(info)
        formats = _build_format_list(info)
        gallery_items: List[Dict[str, Any]] = []

        if media_images._extract_youtube_id(url):
            yt_data = media_images.extract_media_items(url, cookie_file)
            gallery_items.extend(yt_data.get("items") or [])
        elif thumb:
            gallery_items.append({"url": thumb, "title": "Cover", "width": 0, "height": 0, "type": "image"})

        return json.dumps({
            "ok": True,
            "title": title,
            "sourceUrl": url,
            "platform": str(info.get("extractor_key") or urllib.parse.urlparse(url).hostname or "Web"),
            "thumbnailUrl": thumb,
            "durationMs": int(float(info.get("duration") or 0) * 1000) if info.get("duration") else 0,
            "formats": formats,
            "galleryItems": gallery_items,
            "engine": "CHAQUOPY_YTDLP",
        })
    except Exception as exc:
        safe_err = mask_sensitive(str(exc))
        code = classify_error(safe_err)
        if code in ("INVALID_URL", "DRM_PROTECTED"):
            return json.dumps({"ok": False, "errorCode": code, "error": safe_err})
        return _fallback_media_images(url, cookie_file, code, safe_err)


def _fallback_media_images(url: str, cookie_file: Optional[str], err_code: str, err_msg: str) -> str:
    img_data = media_images.extract_media_items(url, cookie_file)
    items = img_data.get("items") or []
    videos = img_data.get("videos") or []
    audios = img_data.get("audios") or []
    if not items and not videos and not audios:
        return json.dumps({"ok": False, "errorCode": err_code, "error": err_msg})

    formats: List[Dict[str, Any]] = []
    for idx, v in enumerate(videos):
        formats.append({
            "id": f"direct_url::{v['url']}",
            "label": v.get("title") or f"Video {idx + 1}",
            "quality": "HD" if "hd" in (v.get("title") or "").lower() else "SD",
            "ext": v.get("ext") or "mp4",
            "mimeType": "video/mp4",
            "estimatedBytes": -1,
            "requiresMerge": False,
            "directUrl": v["url"],
            "height": 0,
            "tbr": 0.0,
        })
    for idx, a in enumerate(audios):
        formats.append({
            "id": f"direct_url::{a['url']}",
            "label": a.get("title") or f"Audio {idx + 1}",
            "quality": "Audio",
            "ext": a.get("ext") or "mp3",
            "mimeType": "audio/mpeg",
            "estimatedBytes": -1,
            "requiresMerge": False,
            "directUrl": a["url"],
            "height": 0,
            "tbr": 0.0,
        })
    for idx, im in enumerate(items[:12], start=1):
        formats.append({
            "id": f"img::{im['url']}",
            "label": im.get("title") or f"Photo {idx}",
            "quality": "Photo",
            "ext": "jpg",
            "mimeType": "image/jpeg",
            "estimatedBytes": -1,
            "requiresMerge": False,
            "directUrl": im["url"],
            "height": int(im.get("height") or 0),
            "tbr": 0.0,
        })
    return json.dumps({
        "ok": True,
        "title": sanitize_filename(str(img_data.get("title") or "VD Player Media"), max_len=120),
        "sourceUrl": url,
        "platform": urllib.parse.urlparse(url).hostname or "Web",
        "thumbnailUrl": items[0]["url"] if items else "",
        "durationMs": 0,
        "formats": formats,
        "galleryItems": items,
        "analysisNotes": img_data.get("notes") or "",
        "engine": "CHAQUOPY_MEDIA_FALLBACK",
    })


def _emit(callback: Any, payload: Dict[str, Any]) -> None:
    if callback is None:
        return
    try:
        callback.emit(json.dumps(payload))
    except Exception:
        pass


def _resolve_downloaded_path(ydl: Any, info: Dict[str, Any], out_dir: str, prefix: str) -> str:
    try:
        req_dl = info.get("requested_downloads") or []
        if req_dl and isinstance(req_dl[0], dict):
            fp = req_dl[0].get("filepath")
            if fp and os.path.isfile(fp):
                return fp
    except Exception:
        pass
    try:
        prep = ydl.prepare_filename(info)
        if prep and os.path.isfile(prep):
            return prep
    except Exception:
        pass
    try:
        candidates = [
            os.path.join(out_dir, f)
            for f in os.listdir(out_dir)
            if f.startswith(prefix) and not f.endswith(".part") and os.path.isfile(os.path.join(out_dir, f))
        ]
        if candidates:
            candidates.sort(key=lambda p: os.path.getmtime(p), reverse=True)
            return candidates[0]
    except Exception:
        pass
    return ""


def download_media(
    url: str,
    out_dir: str,
    format_id: str,
    callback: Any = None,
    cookie_file: Optional[str] = None,
    max_rate_bytes: int = 0,
    cancel_flag_path: Optional[str] = None,
    requires_merge: bool = False,
    ffmpeg_location: Optional[str] = None,
) -> str:
    """Download media with throttled JSON progress updates and progressive/MediaMuxer fallback."""
    ok, reason = media_images.validate_safe_url(url, resolve_dns=True)
    if not ok:
        return json.dumps({"ok": False, "errorCode": "INVALID_URL", "error": reason})

    os.makedirs(out_dir, exist_ok=True)
    if format_id.startswith(("direct_url::", "img::")):
        target = format_id.split("::", 1)[1]
        ext = "jpg" if format_id.startswith("img::") else "mp4"
        dest = os.path.join(out_dir, f"media_{int(time.time() * 1000)}.{ext}")
        return media_images.download_binary_url(target, dest, cookie_file=cookie_file)

    if yt_dlp is None:
        return json.dumps({"ok": False, "errorCode": "ENGINE_OUTDATED", "error": "yt-dlp runtime unavailable"})

    last_emit = [0.0]
    last_downloaded = [0]
    last_total = [0]
    is_yt = bool(media_images._extract_youtube_id(url))

    def check_cancelled():
        if cancel_flag_path and os.path.exists(cancel_flag_path):
            raise RuntimeError("CANCELLED")

    def hook(d: Dict[str, Any]):
        check_cancelled()
        status = str(d.get("status") or "downloading")
        dl = int(d.get("downloaded_bytes") or 0)
        tot = int(d.get("total_bytes") or d.get("total_bytes_estimate") or 0)
        if dl > last_downloaded[0]:
            last_downloaded[0] = dl
        if tot > last_total[0]:
            last_total[0] = tot
        now = time.monotonic()
        if status == "downloading" and (now - last_emit[0]) < 0.25:
            return
        last_emit[0] = now
        _emit(
            callback,
            {
                "stage": "MERGING" if status == "finished" and requires_merge else status.upper(),
                "downloadedBytes": last_downloaded[0],
                "totalBytes": last_total[0],
                "speedBytesPerSec": int(float(d.get("speed") or 0)),
                "etaSeconds": int(float(d.get("eta") or -1)) if d.get("eta") is not None else -1,
            },
        )

    def run_single(selector: str, prefix: str) -> str:
        out_tmpl = os.path.join(out_dir, f"{prefix}.%(ext)s")
        opts = _base_ydl_opts(cookie_file, use_android_youtube_client=is_yt)
        opts["format"] = selector
        opts["outtmpl"] = out_tmpl
        opts["progress_hooks"] = [hook]
        if max_rate_bytes and max_rate_bytes > 0:
            opts["ratelimit"] = int(max_rate_bytes)
        if ffmpeg_location:
            opts["ffmpeg_location"] = ffmpeg_location
        with yt_dlp.YoutubeDL(opts) as ydl:
            info = ydl.extract_info(url, download=True)
            if info and info.get("entries"):
                info = next((e for e in info["entries"] if e), info)
            return _resolve_downloaded_path(ydl, info or {}, out_dir, prefix)

    ts = int(time.time() * 1000)

    # Without FFmpeg on Android: split H.264/HEVC video + M4A audio so MediaMuxerProcessor remuxes natively
    if requires_merge and not ffmpeg_location:
        v_path = ""
        a_path = ""
        try:
            v_path = run_single(f"{format_id}[ext=mp4]/{format_id}", f"mux_v_{ts}")
            a_path = run_single("bestaudio[ext=m4a]/bestaudio[acodec^=mp4a]", f"mux_a_{ts}")
            if v_path and a_path and os.path.isfile(v_path) and os.path.isfile(a_path):
                _emit(
                    callback,
                    {
                        "stage": "MERGING",
                        "downloadedBytes": last_downloaded[0],
                        "totalBytes": last_total[0],
                        "speedBytesPerSec": 0,
                        "etaSeconds": 0,
                    },
                )
                return json.dumps({
                    "ok": True,
                    "needsMux": True,
                    "videoPath": v_path,
                    "audioPath": a_path,
                    "downloadedBytes": last_downloaded[0],
                    "totalBytes": last_total[0],
                })
        except Exception as exc:
            if "CANCELLED" in str(exc):
                return json.dumps({"ok": False, "errorCode": "CANCELLED", "error": "Cancelled by user"})
            for p in (v_path, a_path):
                if p and os.path.isfile(p):
                    try:
                        os.remove(p)
                    except OSError:
                        pass

    try:
        path = run_single(format_id or PROGRESSIVE_FALLBACK_SELECTOR, f"vd_{ts}")
        if path and os.path.isfile(path):
            final_size = os.path.getsize(path)
            return json.dumps({
                "ok": True,
                "needsMux": False,
                "filePath": path,
                "bytesWritten": final_size,
                "downloadedBytes": max(last_downloaded[0], final_size),
                "totalBytes": max(last_total[0], final_size),
            })
    except Exception as exc:
        if "CANCELLED" in str(exc):
            return json.dumps({"ok": False, "errorCode": "CANCELLED", "error": "Cancelled by user"})
        first_err = mask_sensitive(str(exc))
        try:
            path = run_single(PROGRESSIVE_FALLBACK_SELECTOR, f"vd_fb_{ts}")
            if path and os.path.isfile(path):
                final_size = os.path.getsize(path)
                return json.dumps({
                    "ok": True,
                    "needsMux": False,
                    "filePath": path,
                    "bytesWritten": final_size,
                    "downloadedBytes": max(last_downloaded[0], final_size),
                    "totalBytes": max(last_total[0], final_size),
                })
        except Exception as exc2:
            err = mask_sensitive(str(exc2))
            return json.dumps({"ok": False, "errorCode": classify_error(err), "error": err})
        return json.dumps({"ok": False, "errorCode": classify_error(first_err), "error": first_err})

    return json.dumps({"ok": False, "errorCode": "FORMAT_UNAVAILABLE", "error": "Output file was not created"})


def extract_gallery(url: str, cookie_file: Optional[str] = None) -> str:
    return json.dumps(media_images.extract_media_items(url, cookie_file))


def download_image_fallback(
    url: str,
    out_path: str,
    referer: Optional[str] = None,
    cookie_file: Optional[str] = None,
) -> str:
    return media_images.download_binary_url(url, out_path, referer=referer, cookie_file=cookie_file)
