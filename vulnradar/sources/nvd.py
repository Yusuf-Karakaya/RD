"""NIST NVD CVE API 2.0 — tüm yeni CVE'ler, yerelde izleme listesiyle süzülür.

Günde ~800 CVE yayınlanıyor; hepsi çekilir, yalnızca izleme listesine uyanlar kalır.
NVD_API_KEY tanımlıysa hız sınırı 5→50 istek/30 sn olur.
"""

from __future__ import annotations

import time
from datetime import timedelta

from ..config import env
from ..models import Finding, parse_dt, severity_from_score
from . import SourceContext

URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE = 2000


def _fmt(dt) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000")


def best_cvss(metrics: dict) -> float | None:
    best = None
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for m in metrics.get(key) or []:
            score = (m.get("cvssData") or {}).get("baseScore")
            if isinstance(score, (int, float)) and (best is None or score > best):
                best = float(score)
        if best is not None:
            return best  # en yeni CVSS sürümünü tercih et
    return best


def products_of(cve: dict) -> list[str]:
    """CPE (configurations) ve CVE 5 'affected' yapılarından satıcı/ürün çıkarır."""
    found: list[str] = []

    def add(v, p):
        label = f"{v} {p}".replace("_", " ").strip()
        if label and label not in found:
            found.append(label)

    def walk(o):
        if isinstance(o, dict):
            crit = o.get("criteria")
            if isinstance(crit, str) and crit.startswith("cpe:2.3:"):
                parts = crit.split(":")
                if len(parts) > 4:
                    add(parts[3], parts[4])
            if isinstance(o.get("vendor"), str) and isinstance(o.get("product"), str):
                add(o["vendor"], o["product"])
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)

    walk(cve.get("configurations"))
    walk(cve.get("affected"))
    return found[:15]


def collect(ctx: SourceContext) -> list[Finding]:
    start = ctx.since - timedelta(hours=ctx.cfg.get("overlap_hours", 12))
    end = ctx.now
    headers = {}
    key = env("NVD_API_KEY")
    if key:
        headers["apiKey"] = key
    out: list[Finding] = []
    index = 0
    while True:
        data = ctx.http.get_json(URL, headers=headers, params={
            "pubStartDate": _fmt(start), "pubEndDate": _fmt(end),
            "resultsPerPage": PAGE, "startIndex": index,
        })
        for v in data.get("vulnerabilities") or []:
            c = v.get("cve") or {}
            if (c.get("vulnStatus") or "").lower() == "rejected":
                continue
            desc = next((d["value"] for d in c.get("descriptions") or [] if d.get("lang") == "en"), "")
            score = best_cvss(c.get("metrics") or {})
            f = Finding(
                key=c["id"], source="NVD", kind="vuln", cves=[c["id"]],
                title=desc.split(". ")[0][:160] or c["id"], summary=desc,
                url=f"https://nvd.nist.gov/vuln/detail/{c['id']}",
                published=parse_dt(c.get("published")),
                severity=severity_from_score(score), cvss=score, products=products_of(c),
            )
            # Red Hat'in CNA olduğu kayıtlar Red Hat politikasına uyar (yamasız "Important" → özet).
            if "redhat.com" in (c.get("sourceIdentifier") or "") and (score or 0) < 9.0:
                f.cap_priority = ctx.config.source("redhat").get("important_priority", "P3")
            out.append(f)
        total = data.get("totalResults", 0)
        index += data.get("resultsPerPage", PAGE) or PAGE
        if index >= total or index >= PAGE * 5:
            break
        time.sleep(0.7 if key else 6.5)  # NVD hız sınırı
    return out
