"""GitHub Advisory Database: npm, pip, maven, go, … bağımlılık açıkları (DevOps/web servisleri).

GITHUB_TOKEN tanımlıysa hız sınırı yükselir (GitHub Actions bunu kendiliğinden verir).
"""

from __future__ import annotations

import re
from datetime import timedelta

from ..config import env
from ..models import SEVERITY_ORDER, Finding, parse_dt
from . import SourceContext

URL = "https://api.github.com/advisories"
_NEXT_RE = re.compile(r'<([^>]+)>;\s*rel="next"')


def _score(a: dict) -> float | None:
    sev = a.get("cvss_severities") or {}
    for k in ("cvss_v4", "cvss_v3"):
        s = (sev.get(k) or {}).get("score")
        if s:
            return float(s)
    s = (a.get("cvss") or {}).get("score")
    return float(s) if s else None


def collect(ctx: SourceContext) -> list[Finding]:
    since = (ctx.since - timedelta(hours=ctx.cfg.get("overlap_hours", 12))).strftime("%Y-%m-%dT%H:%M:%SZ")
    minimum = SEVERITY_ORDER.get(ctx.cfg.get("min_severity", "medium"), 2)
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    token = env("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"

    url, params = URL, {"type": "reviewed", "published": f">={since}", "per_page": 100,
                        "sort": "published", "direction": "desc"}
    out: list[Finding] = []
    for _ in range(5):
        resp = ctx.http.get(url, headers=headers, params=params)
        for a in resp.json():
            sev = (a.get("severity") or "unknown").lower()
            sev = "medium" if sev == "moderate" else sev
            if SEVERITY_ORDER.get(sev, 0) < minimum or a.get("withdrawn_at"):
                continue
            pkgs = []
            fixes = []
            for v in a.get("vulnerabilities") or []:
                p = v.get("package") or {}
                if p.get("name"):
                    pkgs.append(f"{p.get('ecosystem', '')}/{p['name']}")
                if v.get("first_patched_version"):
                    fixes.append(f"{p.get('name')} {v['first_patched_version']}")
            epss = None
            e = a.get("epss")
            if isinstance(e, list) and e:
                e = e[0]
            if isinstance(e, dict) and e.get("percentage") is not None:
                epss = float(e["percentage"])
            cve = a.get("cve_id")
            out.append(Finding(
                key=cve or a["ghsa_id"], source="GitHub Advisory", kind="vuln",
                cves=[cve] if cve else [], title=a.get("summary") or a["ghsa_id"],
                summary=(a.get("description") or "")[:1500], url=a.get("html_url", ""),
                published=parse_dt(a.get("published_at")), severity=sev, cvss=_score(a),
                packages=pkgs[:15], products=pkgs[:15], epss=epss,
                patch=", ".join(fixes[:3]),
            ))
        m = _NEXT_RE.search(resp.headers.get("link", ""))
        if not m:
            break
        url, params = m.group(1), None
    return out
