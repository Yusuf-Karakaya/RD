"""Genel RSS 2.0 / Atom / JSON Feed okuyucu: üretici duyuruları ve güvenlik haberleri.

Haber akışları, CVE numarası henüz yokken çıkan sıfırıncı gün (0-day) haberlerini
yakalamak için erken uyarı katmanıdır.
"""

from __future__ import annotations

import json
import logging
import re
import xml.etree.ElementTree as ET
from datetime import timedelta

from ..http import HttpError
from ..models import CVE_RE, Finding, html_to_text, parse_dt
from . import SourceContext

log = logging.getLogger(__name__)

ATOM = "{http://www.w3.org/2005/Atom}"
URGENT_RE = re.compile(
    r"zero[- ]?day|0[- ]?day|actively exploited|exploited in the wild|in the wild|"
    r"critical|remote code execution|\bRCE\b|emergency|out[- ]of[- ]band|backdoor|"
    r"sıfırıncı gün|aktif olarak istismar|kritik", re.I)


def parse_feed(body: bytes) -> list[dict]:
    """Ham akışı [{id, title, link, summary, published}] listesine çevirir."""
    text = body.lstrip()
    if text[:1] in (b"{", b"["):
        data = json.loads(body.decode("utf-8"))
        return [{
            "id": it.get("id") or it.get("url"),
            "title": it.get("title") or it.get("summary") or it.get("id") or "",
            "link": it.get("url") or it.get("external_url") or "",
            "summary": it.get("content_text") or html_to_text(it.get("content_html") or "") or it.get("summary") or "",
            "published": it.get("date_published") or it.get("date_modified"),
        } for it in data.get("items", [])]

    root = ET.fromstring(body)
    items = []
    if root.tag == f"{ATOM}feed":
        for e in root.findall(f"{ATOM}entry"):
            link = ""
            for ln in e.findall(f"{ATOM}link"):
                if ln.get("rel", "alternate") == "alternate":
                    link = ln.get("href", "")
                    break
            items.append({
                "id": (e.findtext(f"{ATOM}id") or link).strip(),
                "title": (e.findtext(f"{ATOM}title") or "").strip(),
                "link": link.strip(),
                "summary": html_to_text(e.findtext(f"{ATOM}summary") or e.findtext(f"{ATOM}content") or ""),
                "published": e.findtext(f"{ATOM}published") or e.findtext(f"{ATOM}updated"),
            })
        return items
    for it in root.iter("item"):
        link = (it.findtext("link") or "").strip()
        items.append({
            "id": (it.findtext("guid") or link).strip(),
            "title": (it.findtext("title") or "").strip(),
            "link": link,
            "summary": html_to_text(it.findtext("description") or ""),
            "published": it.findtext("pubDate") or it.findtext("{http://purl.org/dc/elements/1.1/}date"),
        })
    return items


def collect(ctx: SourceContext) -> list[Finding]:
    out: list[Finding] = []
    cutoff = ctx.since - timedelta(hours=12)
    errors = []
    for feed in ctx.config.feeds:
        if not feed.get("enabled", True):
            continue
        name, kind = feed["name"], feed.get("type", "news")
        try:
            entries = parse_feed(ctx.http.get(feed["url"]).body)
        except (HttpError, ET.ParseError, ValueError) as e:
            log.warning("Akış okunamadı (%s): %s", name, e)
            errors.append(name)
            continue
        for en in entries:
            published = parse_dt(en["published"])
            if published and published < cutoff:
                continue
            uid = en["id"] or en["link"] or en["title"]
            text = f"{en['title']}\n{en['summary']}"
            urgent = bool(URGENT_RE.search(en["title"]))
            f = Finding(
                key=f"FEED:{name}:{uid}"[:300], source=name,
                kind="advisory" if kind == "vendor" else "news",
                title=en["title"], summary=en["summary"][:1500], url=en["link"],
                published=published, cves=CVE_RE.findall(text),
                products=[feed["product"]] if feed.get("product") else [],
            )
            # Üretici duyurusu → izleme listesine uyarsa en az P2.
            # Haber → yalnızca başlıkta aciliyet sinyali varsa P2, yoksa günlük özet.
            if kind == "vendor":
                f.hint_priority = feed.get("priority", "P2")
            else:
                f.hint_priority = feed.get("priority", "P2" if urgent else "P3")
            if feed.get("match") == "all":
                f.fallback_match = feed.get("product") or name
            out.append(f)
    if errors and len(errors) == len([f for f in ctx.config.feeds if f.get("enabled", True)]):
        raise HttpError("feeds", None, "hiçbir akış okunamadı: " + ", ".join(errors))
    return out
