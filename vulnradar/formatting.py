"""Bildirim içerikleri (Türkçe) ve kanal biçimleri: Telegram HTML, Markdown, düz metin."""

from __future__ import annotations

import html
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from .models import SEVERITY_TR, Finding, shorten

LEVEL = {
    "P1": ("🚨", "KRİTİK"),
    "P2": ("⚠️", "ÖNEMLİ"),
    "P3": ("ℹ️", "BİLGİ"),
    "INFO": ("📡", "RADAR"),
    "PATCH": ("✅", "YAMA"),
    "WARN": ("🛠️", "SİSTEM"),
}

try:
    from zoneinfo import ZoneInfo
    TZ = ZoneInfo("Europe/Istanbul")
except Exception:  # tzdata yoksa: Türkiye 2016'dan beri sabit UTC+3
    TZ = timezone(timedelta(hours=3))


def local(dt: datetime | None) -> str:
    return dt.astimezone(TZ).strftime("%d.%m.%Y %H:%M") if dt else ""


@dataclass
class Message:
    level: str                                  # P1/P2/P3/INFO/PATCH/WARN
    title: str                                  # kısa başlık (e-posta konusu, ntfy başlığı)
    subtitle: str = ""
    fields: list[tuple[str, str]] = field(default_factory=list)
    text: str = ""
    bullets: list[tuple[str, str]] = field(default_factory=list)   # (metin, url)
    links: list[tuple[str, str]] = field(default_factory=list)     # (ad, url)
    url: str = ""

    @property
    def emoji(self) -> str:
        return LEVEL.get(self.level, ("", ""))[0]

    @property
    def headline(self) -> str:
        e, label = LEVEL.get(self.level, ("", self.level))
        return f"{e} {label} · {self.title}".strip()


# --- Bulgu → mesaj ---------------------------------------------------------------

def finding_message(f: Finding) -> Message:
    m = Message(level=f.priority if f.priority in LEVEL else "P3",
                title=display_key(f) or f.source, subtitle=shorten(f.title, 220), url=f.url)
    if f.reason:
        m.fields.append(("Neden", f.reason))
    if f.matched:
        m.fields.append(("Eşleşme", ", ".join(f.matched)))
    elif f.kev:
        m.fields.append(("Eşleşme", "izleme listenizde değil — her CISA KEV eklemesi bildirilir"))

    sev = []
    if f.severity != "unknown":
        sev.append(SEVERITY_TR[f.severity])
    if f.vendor_severity:  # yalnızca Red Hat kendi derecesini verir (Important, Critical …)
        sev.append(f"(Red Hat: {f.vendor_severity})")
    if f.cvss is not None:
        sev.append(f"CVSS {f.cvss:.1f}")
    if sev:
        m.fields.append(("Önem", " ".join(sev)))

    exploit = []
    if f.kev:
        exploit.append("AKTİF OLARAK İSTİSMAR EDİLİYOR (CISA KEV)")
    elif f.exploited:
        exploit.append("İstismar edildiği bildiriliyor")
    if f.ransomware:
        exploit.append("fidye yazılımı kampanyalarında kullanılıyor")
    if f.kev_due:
        exploit.append(f"CISA kapatma son tarihi: {f.kev_due}")
    if exploit:
        m.fields.append(("İstismar", " · ".join(exploit)))
    if f.epss is not None:
        m.fields.append(("EPSS", f"%{f.epss * 100:.1f} (30 gün içinde istismar olasılığı)".replace(".", ",")))
    if f.products:
        prods = f.products[:6]
        more = f" +{len(f.products) - 6}" if len(f.products) > 6 else ""
        m.fields.append(("Etkilenen", "; ".join(prods) + more))
    if f.cves and (len(f.cves) > 1 or f.cves[0] != f.key):
        m.fields.append(("CVE", ", ".join(f.cves[:8]) + (" …" if len(f.cves) > 8 else "")))
    if f.patch:
        m.fields.append(("Yama", f.patch))
    if f.published:
        m.fields.append(("Yayın", local(f.published)))
    m.fields.append(("Kaynak", ", ".join(f.sources)))
    m.text = shorten(f.summary, 450) if f.summary and f.summary != f.title else ""
    seen_urls = set()
    for name, url in f.links.items():
        if url and url not in seen_urls and len(m.links) < 5:
            seen_urls.add(url)
            m.links.append((name, url))
    return m


def display_key(f: Finding) -> str:
    if f.key.startswith("FEED:"):
        return ""
    return f.key[4:] if f.key.startswith("SGB:") else f.key


def bullet_for(f: Finding) -> tuple[str, str]:
    tag = f"[{', '.join(f.matched[:2])}] " if f.matched else ""
    sev = f" ({SEVERITY_TR[f.severity]})" if f.severity != "unknown" else ""
    key = display_key(f)
    title = shorten(f.title, 110)
    prefix = "" if not key or title.startswith(key) else key + " "
    return (f"{tag}{prefix}{title}{sev}", f.url)


def errata_group_message(members: list[Finding]) -> Message:
    """Aynı paket(ler) için farklı RHEL akışlarına çıkan RHSA'ları tek mesajda toplar."""
    lead = members[0]
    pkgs = ", ".join(lead.packages[:3]) or "paket"
    products, cves = [], set()
    for f in members:
        cves.update(f.cves)
        products += [p for p in f.products if p not in products]
    m = Message(level=lead.priority, title=f"{pkgs} güvenlik güncellemesi ({len(members)} RHSA)",
                subtitle=f"Red Hat {lead.vendor_severity or ''} errata yayımlandı: yama mevcut.".replace("  ", " "),
                url=lead.url)
    if lead.matched:
        m.fields.append(("Eşleşme", ", ".join(lead.matched)))
    m.fields.append(("Önem", f"{SEVERITY_TR[lead.severity]} (Red Hat: {lead.vendor_severity})"))
    if any(f.kev for f in members):
        m.fields.append(("İstismar", "AKTİF OLARAK İSTİSMAR EDİLİYOR (CISA KEV)"))
    m.fields.append(("Etkilenen", "; ".join(products[:8])))
    cl = sorted(cves)
    m.fields.append(("CVE", f"{len(cl)} adet: " + ", ".join(cl[:8]) + (" …" if len(cl) > 8 else "")))
    m.bullets = [(f"{f.key} — {', '.join(f.products[:2])}", f.url) for f in members[:15]]
    return m


# --- Kanal biçimleri -----------------------------------------------------------------

def _e(s: str) -> str:
    return html.escape(s or "", quote=False)


def to_telegram_html(m: Message, limit: int = 4000) -> str:
    out = [f"<b>{_e(m.headline)}</b>"]
    if m.subtitle:
        out.append(_e(m.subtitle))
    if m.fields:
        out.append("")
        out += [f"<b>{_e(k)}:</b> {_e(v)}" for k, v in m.fields]
    if m.text:
        out += ["", f"<i>{_e(m.text)}</i>"]
    if m.bullets:
        out.append("")
        for text, url in m.bullets:
            out.append(f"• <a href=\"{html.escape(url)}\">{_e(text)}</a>" if url else f"• {_e(text)}")
    if m.links:
        out += ["", " · ".join(f"<a href=\"{html.escape(u)}\">{_e(n)}</a>" for n, u in m.links if u)]
    return _cut_lines(out, limit)


def to_markdown(m: Message, limit: int = 3800, slack: bool = False) -> str:
    b = (lambda s: f"*{s}*") if slack else (lambda s: f"**{s}**")
    link = (lambda n, u: f"<{u}|{n}>") if slack else (lambda n, u: f"[{n}]({u})")
    out = [b(m.headline)]
    if m.subtitle:
        out.append(m.subtitle)
    if m.fields:
        out.append("")
        out += [f"{b(k + ':')} {v}" for k, v in m.fields]
    if m.text:
        out += ["", f"_{m.text}_"]
    if m.bullets:
        out.append("")
        out += [f"• {link(t, u)}" if u else f"• {t}" for t, u in m.bullets]
    if m.links:
        out += ["", " · ".join(link(n, u) for n, u in m.links if u)]
    return _cut_lines(out, limit)


def to_text(m: Message, limit: int | None = None) -> str:
    out = [m.headline]
    if m.subtitle:
        out.append(m.subtitle)
    if m.fields:
        out.append("")
        out += [f"{k}: {v}" for k, v in m.fields]
    if m.text:
        out += ["", m.text]
    if m.bullets:
        out.append("")
        out += [f"- {t}" + (f"\n  {u}" if u else "") for t, u in m.bullets]
    if m.links:
        out += ["", *[f"{n}: {u}" for n, u in m.links if u]]
    return _cut_lines(out, limit) if limit else "\n".join(out)


def to_whatsapp(m: Message, limit: int = 3000) -> str:
    """WhatsApp/BiP sohbet biçimi: *kalın*, _italik_; bağlantılar düz adres (uygulama tıklanabilir yapar)."""
    out = [f"*{m.headline}*"]
    if m.subtitle:
        out.append(m.subtitle)
    if m.fields:
        out.append("")
        out += [f"*{k}:* {v}" for k, v in m.fields]
    if m.text:
        out += ["", f"_{m.text}_"]
    if m.bullets:
        out.append("")
        out += [f"• {t}" + (f"\n  {u}" if u else "") for t, u in m.bullets]
    links = [(n, u) for n, u in m.links if u]
    if m.url and m.url not in {u for _, u in links}:
        links.insert(0, ("Ayrıntı", m.url))
    if links:
        out += ["", *[f"{n}: {u}" for n, u in links]]
    return _cut_lines(out, limit)


def to_one_line(m: Message, limit: int = 900) -> str:
    """WhatsApp şablon parametresi: satır sonu, sekme ve 4'ten fazla ardışık boşluk kabul edilmez."""
    parts = [m.headline]
    if m.subtitle:
        parts.append(m.subtitle)
    parts += [f"{k}: {v}" for k, v in m.fields[:4]]
    if m.bullets:
        parts.append("; ".join(t for t, _ in m.bullets[:5]) + (" …" if len(m.bullets) > 5 else ""))
    url = m.url or next((u for _, u in m.links if u), "")
    tail = f" — {url}" if url else ""
    text = re.sub(r"\s+", " ", " — ".join(p for p in parts if p)).strip()
    if len(text) + len(tail) > limit:
        text = text[: max(0, limit - len(tail) - 1)].rstrip() + "…"
    return text + tail


def _cut_lines(lines: list[str], limit: int) -> str:
    text = "\n".join(lines)
    if len(text) <= limit:
        return text
    kept, size = [], 0
    for ln in lines:
        if size + len(ln) + 1 > limit - 40:
            break
        kept.append(ln)
        size += len(ln) + 1
    kept.append(f"… (+{len(lines) - len(kept)} satır kısaltıldı)")
    return "\n".join(kept)
