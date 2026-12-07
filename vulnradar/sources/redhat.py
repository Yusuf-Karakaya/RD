"""Red Hat Security Data API: CVE kayıtları ve RHSA (errata/yama) bildirimleri.

https://access.redhat.com/hydra/rest/securitydata/cve.json
https://access.redhat.com/hydra/rest/securitydata/csaf.json
"""

from __future__ import annotations

import json
import logging
import re
from datetime import timedelta

from ..config import REDHAT_SEVERITIES
from ..http import HttpError
from ..models import Finding, parse_dt
from . import SourceContext

log = logging.getLogger(__name__)

BASE = "https://access.redhat.com/hydra/rest/securitydata"
SEV_MAP = {"critical": "critical", "important": "high", "moderate": "medium", "low": "low"}


def _min_ok(sev: str, minimum: str) -> bool:
    try:
        return REDHAT_SEVERITIES.index((sev or "").lower()) >= REDHAT_SEVERITIES.index(minimum)
    except ValueError:
        return False


def _clean_title(desc: str) -> str:
    # "kernel: kernel: Denial of service ..." → "kernel: Denial of service ..."
    parts = [p.strip() for p in (desc or "").split(":")]
    while len(parts) > 2 and parts[0] == parts[1]:
        parts.pop(0)
    return ": ".join(parts)


def _paged(ctx: SourceContext, endpoint: str, params: dict, max_pages: int = 10) -> list[dict]:
    out: list[dict] = []
    for page in range(1, max_pages + 1):
        p = dict(params, page=page)
        batch = ctx.http.get_json(f"{BASE}/{endpoint}", params=p) or []
        out.extend(batch)
        if len(batch) < int(params.get("per_page", 1000)):
            break
    return out


def collect_cves(ctx: SourceContext) -> list[Finding]:
    minimum = ctx.cfg.get("min_severity", "important")
    after = (ctx.since - timedelta(days=ctx.cfg.get("overlap_days", 3))).date().isoformat()
    items = _paged(ctx, "cve.json", {"after": after, "per_page": 1000})

    findings: list[Finding] = []
    details_left = int(ctx.cfg.get("max_details_per_run", 60))
    for it in items:
        cve = it.get("CVE")
        sev = (it.get("severity") or "").lower()
        if not cve or not _min_ok(sev, minimum):
            continue
        score = _float(it.get("cvss3_score"))
        f = Finding(
            key=cve, source="Red Hat", kind="vuln", cves=[cve],
            title=_clean_title(it.get("bugzilla_description") or cve),
            url=f"https://access.redhat.com/security/cve/{cve}",
            published=parse_dt(it.get("public_date")),
            severity=SEV_MAP.get(sev, "unknown"), vendor_severity=sev.capitalize(),
            cvss=score, packages=list(it.get("affected_packages") or [])[:20],
            products=["Red Hat"],
        )
        if it.get("advisories"):
            f.patch = ", ".join(it["advisories"][:3])
        if sev == "important":
            # Red Hat "Important" CVE'lerin büyük çoğunluğu (özellikle kernel) yaması olmayan,
            # istismar sinyali taşımayan kayıtlar. Varsayılan: özete düşer; yaması (RHSA)
            # çıkınca ya da KEV/EPSS sinyali gelince anında bildirilir.
            f.cap_priority = ctx.cfg.get("important_priority", "P3")
        # Etkilenen ürünler (RHEL 9, OpenShift 4.x …) yalnızca ayrıntı kaydında bulunur.
        got_detail = False
        if details_left > 0 and not ctx.known(cve):
            details_left -= 1
            try:
                got_detail = _enrich_detail(ctx, f, it.get("resource_url") or f"{BASE}/cve/{cve}.json")
            except (HttpError, ValueError) as e:
                log.warning("Red Hat ayrıntısı alınamadı %s: %s", cve, e)
        if not got_detail:
            # Ürün listesi yoksa (ayrıntı alınamadı ya da Red Hat henüz ürün analizi yapmadı)
            # izleme listesiyle doğru eşleştiremeyiz; Red Hat'in
            # "important/critical" dediği kaydı kaçırmamak için genel etiketle eşleştir.
            f.fallback_match = ctx.cfg.get("fallback_match", "Red Hat")
        findings.append(f)
    return findings


def _enrich_detail(ctx: SourceContext, f: Finding, url: str) -> bool:
    """Ayrıntıyı ekler; etkilenen ürün bilgisi bulunduysa True döner."""
    d = ctx.http.get_json(url)
    if isinstance(d, str):  # API bazen JSON'u ikinci kez string olarak kodluyor
        d = json.loads(d)
    if not isinstance(d, dict):
        raise ValueError(f"beklenmeyen yanıt: {url}")
    details = d.get("details") or []
    if isinstance(details, list):
        f.summary = " ".join(details)
    statement = d.get("statement")
    if statement and len(f.summary) < 600:
        f.summary = (f.summary + "\nRed Hat notu: " + statement).strip()

    products: dict[str, str] = {}
    advisories: list[str] = []
    for ar in d.get("affected_release") or []:
        name = ar.get("product_name")
        adv = ar.get("advisory")
        if name:
            products[name] = f"yama: {adv}" if adv else "yama var"
        if adv and adv not in advisories:
            advisories.append(adv)
    for ps in d.get("package_state") or []:
        name, state = ps.get("product_name"), ps.get("fix_state")
        if not name or state in ("Not affected", "Out of support scope"):
            continue
        products.setdefault(name, state or "")
    if products:
        f.products = [f"{n} ({s})" if s else n for n, s in products.items()]
    if advisories:
        f.patch = ", ".join(advisories[:3])
    return bool(products)


# --- RHSA (errata) -----------------------------------------------------------------

_EL_RE = re.compile(r"\.el(\d+)(?:_(\d+))?")
_OCP_RE = re.compile(r"rhaos(\d+\.\d+)")


def _package_name(nevra: str) -> str:
    if "/" in nevra:  # konteyner imajı: registry.redhat.io/ns/imaj-rhel9@sha256:… → imaj-rhel9
        return re.split(r"[@:]", nevra.rsplit("/", 1)[-1])[0]
    m = re.match(r"^(.+?)-\d+:", nevra)
    if m:
        return m.group(1)
    parts = nevra.rsplit("-", 2)
    return parts[0] if len(parts) == 3 else nevra


def infer_products(packages: list[str]) -> list[str]:
    found: list[str] = []
    for p in packages:
        m = _OCP_RE.search(p)
        if m:
            label = f"OpenShift Container Platform {m.group(1)}"
        else:
            m = _EL_RE.search(p)
            if not m:
                continue
            label = f"Red Hat Enterprise Linux {m.group(1)}" + (f" (el{m.group(1)}_{m.group(2)})" if m.group(2) else "")
        if label not in found:
            found.append(label)
    return found


def collect_errata(ctx: SourceContext) -> list[Finding]:
    minimum = ctx.cfg.get("min_severity", "important")
    after = (ctx.since - timedelta(days=ctx.cfg.get("overlap_days", 2))).date().isoformat()
    items = _paged(ctx, "csaf.json", {"after": after, "per_page": 1000})

    findings: list[Finding] = []
    for it in items:
        rhsa = it.get("RHSA")
        sev = (it.get("severity") or "").lower()
        if not rhsa or not _min_ok(sev, minimum):
            continue
        released = list(it.get("released_packages") or [])
        src = [p for p in released if p.endswith(".src")] or released
        names = []
        for p in src:
            n = _package_name(p)
            if n not in names:
                names.append(n)
        products = infer_products(released)
        cves = list(it.get("CVEs") or [])
        title = f"{rhsa}: {', '.join(names[:4]) or 'güvenlik güncellemesi'}"
        if products:
            title += f" — {', '.join(products[:3])}"
        f = Finding(
            key=rhsa, source="Red Hat Errata", kind="advisory", title=title,
            url=f"https://access.redhat.com/errata/{rhsa}",
            summary=f"{len(cves)} CVE kapatılıyor: {', '.join(cves[:12])}{' …' if len(cves) > 12 else ''}",
            published=parse_dt(it.get("released_on")), cves=cves,
            severity=SEV_MAP.get(sev, "unknown"), vendor_severity=sev.capitalize(),
            products=products or ["Red Hat"], packages=names[:20], patch=rhsa,
        )
        if sev == "important":
            f.cap_priority = ctx.cfg.get("important_priority", "")
        findings.append(f)
    return findings


def _float(v):
    try:
        return float(v) if v not in (None, "") else None
    except (TypeError, ValueError):
        return None
