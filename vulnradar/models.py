"""Ortak veri modeli ve yardımcılar."""

from __future__ import annotations

import html
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)

SEVERITY_ORDER = {"unknown": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SEVERITY_TR = {
    "critical": "Kritik",
    "high": "Yüksek",
    "medium": "Orta",
    "low": "Düşük",
    "unknown": "Belirsiz",
}

# P1: hemen, yüksek öncelikli push · P2: hemen, normal push · P3: günlük özet · DROP: yok say
PRIORITIES = ("P1", "P2", "P3", "DROP")
PRIORITY_RANK = {"P1": 3, "P2": 2, "P3": 1, "DROP": 0}


@dataclass
class Finding:
    key: str                      # tekil anahtar: CVE kimliği veya "kaynak:kimlik"
    source: str                   # örn. "Red Hat", "NVD", "CISA KEV"
    title: str
    url: str
    summary: str = ""
    published: datetime | None = None
    kind: str = "vuln"            # vuln | advisory | news
    cves: list[str] = field(default_factory=list)
    severity: str = "unknown"     # critical/high/medium/low/unknown
    vendor_severity: str = ""     # kaynaktaki özgün etiket (örn. Red Hat "Important")
    cvss: float | None = None
    products: list[str] = field(default_factory=list)
    packages: list[str] = field(default_factory=list)
    kev: bool = False
    exploited: bool = False       # KEV dışı istismar işareti (ör. SGB bildirimi)
    ransomware: bool = False
    kev_due: str = ""
    epss: float | None = None
    patch: str = ""               # yama/errata kimliği
    sources: list[str] = field(default_factory=list)
    links: dict[str, str] = field(default_factory=dict)
    hint_priority: str = ""       # kaynağın önerdiği asgari öncelik
    fallback_match: str = ""      # izleme listesi eşleşmezse kullanılacak etiket (yalnız yeni kayıtlarda)
    cap_priority: str = ""        # istismar sinyali (KEV/EPSS) yoksa en fazla bu seviye
    # motor tarafından doldurulur
    matched: list[str] = field(default_factory=list)
    priority: str = "DROP"
    reason: str = ""

    def __post_init__(self):
        if not self.sources:
            self.sources = [self.source]
        if self.url and self.source not in self.links:
            self.links[self.source] = self.url
        self.cves = sorted({c.upper() for c in self.cves})
        self.products = _uniq(self.products)
        self.severity = self.severity if self.severity in SEVERITY_ORDER else "unknown"

    @property
    def sev_rank(self) -> int:
        return SEVERITY_ORDER.get(self.severity, 0)

    def text_for_matching(self, include_summary: bool = False) -> str:
        # Varsayılan: başlık + ürün + paket. Uzun açıklamalarda geçen "Docker", "sudo" gibi
        # yan kelimeler yanlış eşleşme üretiyor; bu yüzden özet metni dahil edilmez.
        parts = [self.title, " ".join(self.products), " ".join(self.packages)]
        if include_summary:
            parts.append(self.summary)
        return " \n".join(parts)

    def merge(self, other: "Finding") -> None:
        """Aynı CVE için farklı kaynaklardan gelen bilgiyi birleştirir."""
        for s in other.sources:
            if s not in self.sources:
                self.sources.append(s)
        for k, v in other.links.items():
            self.links.setdefault(k, v)
        if other.sev_rank > self.sev_rank:
            self.severity = other.severity
        if other.cvss is not None and (self.cvss is None or other.cvss > self.cvss):
            self.cvss = other.cvss
        if not self.vendor_severity and other.vendor_severity:
            self.vendor_severity = other.vendor_severity
        if len(other.summary) > len(self.summary) and other.source != "CISA KEV":
            self.summary = other.summary
        if self.source == "NVD" and other.source != "NVD":
            # Üretici/CERT başlığı NVD açıklamasından daha okunaklıdır.
            self.title, self.url, self.source = other.title, other.url, other.source
        self.products = _uniq(self.products + other.products)
        self.packages = _uniq(self.packages + other.packages)
        self.cves = sorted(set(self.cves) | set(other.cves))
        self.kev = self.kev or other.kev
        self.exploited = self.exploited or other.exploited
        self.ransomware = self.ransomware or other.ransomware
        self.kev_due = self.kev_due or other.kev_due
        self.patch = self.patch or other.patch
        self.cap_priority = self.cap_priority or other.cap_priority
        if other.epss is not None:
            self.epss = max(self.epss or 0.0, other.epss)
        if PRIORITY_RANK.get(other.hint_priority, 0) > PRIORITY_RANK.get(self.hint_priority, 0):
            self.hint_priority = other.hint_priority
        if other.published and (not self.published or other.published < self.published):
            self.published = other.published


def _uniq(items):
    seen, out = set(), []
    for i in items:
        k = (i or "").lower().replace("_", " ")
        if i and k not in seen:
            seen.add(k)
            out.append(i)
    return out


def severity_from_score(score: float | None) -> str:
    if score is None:
        return "unknown"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "unknown"


def html_to_text(s: str) -> str:
    s = re.sub(r"(?is)<(script|style).*?</\1>", " ", s or "")
    s = re.sub(r"(?i)<br\s*/?>|</p>|</li>|</h\d>", "\n", s)
    s = re.sub(r"<[^>]+>", " ", s)
    s = html.unescape(s)
    s = re.sub(r"[ \t\r\f\v]+", " ", s)
    s = re.sub(r"\n\s*\n+", "\n", s)
    return s.strip()


def shorten(s: str, n: int) -> str:
    s = re.sub(r"\s+", " ", s or "").strip()
    return s if len(s) <= n else s[: n - 1].rstrip() + "…"


def parse_dt(value) -> datetime | None:
    """ISO-8601, 'YYYY-MM-DD HH:MM:SS.ffffff', 'YYYY-MM-DD' ve RFC-822 biçimlerini okur (UTC)."""
    if not value:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    v = str(value).strip()
    try:
        dt = datetime.fromisoformat(v.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        pass
    try:
        from email.utils import parsedate_to_datetime
        dt = parsedate_to_datetime(v)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError, IndexError):
        return None


def utcnow() -> datetime:
    return datetime.now(timezone.utc)
