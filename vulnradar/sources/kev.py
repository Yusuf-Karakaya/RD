"""CISA Known Exploited Vulnerabilities: gerçekten istismar edilen açıklar.

Katalog her çalıştırmada koşullu GET (ETag) ile alınır; değişmediyse 304 döner.
"""

from __future__ import annotations

from datetime import timedelta

from ..models import Finding, parse_dt
from . import SourceContext

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def collect(ctx: SourceContext) -> list[Finding]:
    headers = {}
    if ctx.state.get("etag"):
        headers["If-None-Match"] = ctx.state["etag"]
    resp = ctx.http.get(URL, headers=headers, ok_statuses=(200, 304))
    if resp.status == 304:
        ctx.kev_ids.update(ctx.state.get("ids", []))
        return []
    data = resp.json()
    vulns = data.get("vulnerabilities") or []
    ids = sorted({v["cveID"] for v in vulns if v.get("cveID")})
    ctx.state["ids"] = ids
    ctx.state["etag"] = resp.headers.get("etag", "")
    ctx.kev_ids.update(ids)

    cutoff = (ctx.since - timedelta(days=2)).date().isoformat()
    out: list[Finding] = []
    for v in vulns:
        if (v.get("dateAdded") or "") < cutoff:
            continue
        cve = v["cveID"]
        vendor, product = v.get("vendorProject", ""), v.get("product", "")
        out.append(Finding(
            key=cve, source="CISA KEV", kind="vuln", cves=[cve],
            title=v.get("vulnerabilityName") or f"{vendor} {product}",
            summary=v.get("shortDescription", ""),
            url=f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={cve}",
            published=parse_dt(v.get("dateAdded")),
            products=[f"{vendor} {product}".strip()],
            kev=True, exploited=True, kev_due=v.get("dueDate", ""),
            ransomware=(v.get("knownRansomwareCampaignUse") or "").lower() == "known",
        ))
    return out
