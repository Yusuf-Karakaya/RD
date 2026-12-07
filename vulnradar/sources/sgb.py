"""T.C. Siber Güvenlik Başkanlığı (eski USOM) güvenlik bildirimleri — Türkçe kaynak.

USOM'un yayınları siberguvenlik.gov.tr'ye taşındı; sitenin kullandığı açık JSON uç noktası:
https://siberguvenlik.gov.tr/api/incident/index?language=tr&page=N
"""

from __future__ import annotations

import re
from datetime import timedelta

from ..models import CVE_RE, Finding, html_to_text, parse_dt, severity_from_score
from . import SourceContext

API = "https://siberguvenlik.gov.tr/api/incident/index"
DETAIL = "https://siberguvenlik.gov.tr/guvenlik-bildirimleri/detay/{slug}"

_CVSS_RE = re.compile(r"CVSS[^0-9]{0,120}?(\d{1,2}[.,]\d)", re.I | re.S)
_EXPLOITED_RE = re.compile(
    r"istismar edildiği (tespit|bildiril|görül)|aktif olarak istismar|sıfırıncı gün|zero-day|"
    r"exploitation detected|actively exploited", re.I)
_CRITICAL_RE = re.compile(r"kritik (önem|seviye|derece)|critical", re.I)


def parse_notice(m: dict) -> Finding:
    text = html_to_text(m.get("desc") or "")
    title = (m.get("title") or "").strip()
    cves = sorted({c.upper() for c in CVE_RE.findall(text)})
    score = None
    sm = _CVSS_RE.search(text)
    if sm:
        try:
            score = float(sm.group(1).replace(",", "."))
            score = score if score <= 10 else None
        except ValueError:
            score = None
    severity = severity_from_score(score)
    if severity == "unknown" and _CRITICAL_RE.search(text):
        severity = "critical"
    tags = (m.get("tags") or "")
    tags = [t.strip() for t in tags.strip("{}").split(",") if t.strip() and t.strip() != "None"]
    # Başlıktaki parantez içi: "TR-26-1705 (RabbitMQ Güvenlik Zafiyeti)"
    pm = re.search(r"\(([^)]+)\)", title)
    product = pm.group(1) if pm else ""
    product = re.sub(r"\s*(Güvenlik (Zafiyeti|Bildirimi|Duyurusu|Güncellemesi)|Zafiyeti)$", "", product).strip()
    summary = text
    for marker in ("Genel Bilgi",):
        summary = summary.replace(marker, "", 1).strip()
    return Finding(
        key=f"SGB:{(m.get('slug') or m.get('id'))}".upper(), source="Siber Güvenlik Başkanlığı",
        kind="advisory", title=title, summary=summary,
        url=DETAIL.format(slug=m.get("slug") or m.get("id")),
        published=parse_dt(m.get("date")), cves=cves, severity=severity, cvss=score,
        products=[p for p in [product] + tags if p], exploited=bool(_EXPLOITED_RE.search(text)),
        hint_priority="P2",  # CERT tarafından seçilmiş bildirim: eşleşirse en az P2
    )


def collect(ctx: SourceContext) -> list[Finding]:
    out: list[Finding] = []
    cutoff = ctx.since - timedelta(hours=6)
    for page in range(1, int(ctx.cfg.get("max_pages", 5)) + 1):
        data = ctx.http.get_json(API, params={"language": "tr", "page": page})
        models = data.get("models") or []
        older = False
        for m in models:
            f = parse_notice(m)
            if f.published and f.published < cutoff:
                older = True
                continue
            out.append(f)
        if older or not models or page >= int(data.get("pageCount") or 1):
            break
    return out
