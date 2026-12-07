"""Toplama → birleştirme → eşleştirme → zenginleştirme → önceliklendirme → bildirim.

Öncelik kuralları (izleme listesine uyan bulgular için):
  P1 (anında, acil)  : CISA KEV / istismar ediliyor, Kritik, CVSS ≥ 9, EPSS ≥ %50
  P2 (anında)        : Yüksek/Important, CVSS ≥ 7, EPSS ≥ %10, üretici duyurusu, SGB bildirimi
  P3 (günlük özet)   : diğer eşleşmeler
İzleme listesine uymayanlar atılır; yalnızca CISA KEV eklemeleri (P2) ve istenirse
Türkçe SGB bildirimleri (P3) istisnadır.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .config import Config
from .formatting import TZ, Message, bullet_for, errata_group_message, finding_message, local
from .http import Http, HttpError
from .models import PRIORITY_RANK, Finding, shorten, utcnow
from .notifiers import Notifier, dispatch
from .sources import SourceContext, registry

log = logging.getLogger(__name__)

EPSS_URL = "https://api.first.org/data/v1/epss"
MAX_LOOKBACK = timedelta(days=7)


def _rank(p: str) -> int:
    return PRIORITY_RANK.get(p or "DROP", 0)


def _component(f: Finding) -> str:
    """Red Hat başlığındaki bileşen ("kernel: …" → "kernel"); özet gruplaması için."""
    if f.source == "Red Hat Errata" and f.packages:
        return f.packages[0]
    if f.source == "Red Hat" and ":" in f.title:
        return f.title.split(":", 1)[0].strip()[:40]
    if f.title.lower().startswith("in the linux kernel"):
        return "Linux kernel"
    return ""


@dataclass
class RunResult:
    scanned: int = 0
    findings: list[Finding] = field(default_factory=list)
    instant: list[Finding] = field(default_factory=list)
    digest: list[Finding] = field(default_factory=list)
    errors: dict[str, str] = field(default_factory=dict)
    sent: int = 0


class Engine:
    def __init__(self, config: Config, state: dict, http: Http, notifiers: list[Notifier],
                 now: datetime | None = None, lookback_hours: float | None = None):
        self.config = config
        self.state = state
        self.http = http
        self.notifiers = notifiers
        self.now = now or utcnow()
        self.lookback = timedelta(hours=lookback_hours or config.general["initial_lookback_hours"])
        self.kev_ids: set[str] = set()

    # --- 1. Toplama -----------------------------------------------------------------
    def collect(self, result: RunResult, only: set[str] | None = None) -> list[Finding]:
        items = self.state["items"]
        found: list[Finding] = []
        for name, label, fn in registry():
            cfg = self.config.source(name)
            if not cfg.get("enabled", True) or (only and name not in only):
                continue
            st = self.state["sources"].setdefault(name, {})
            last = st.get("last_success")
            since = datetime.fromisoformat(last) if last else self.now - self.lookback
            since = max(since, self.now - MAX_LOOKBACK)
            ctx = SourceContext(http=self.http, config=self.config, cfg=cfg, since=since,
                                now=self.now, state=st.setdefault("data", {}),
                                known=lambda k: k in items, kev_ids=self.kev_ids)
            try:
                got = fn(ctx)
            except Exception as e:  # bir kaynağın hatası diğerlerini durdurmamalı
                log.debug("kaynak hatası ayrıntısı", exc_info=True)
                st["fail_count"] = st.get("fail_count", 0) + 1
                st["last_error"] = shorten(str(e), 300)
                result.errors[label] = st["last_error"]
                log.warning("Kaynak hatası [%s] (%s. kez): %s", label, st["fail_count"], e)
                if name == "kev":
                    self.kev_ids.update(st.get("data", {}).get("ids", []))
                continue
            log.info("%-34s %5d kayıt", label, len(got))
            if st.get("alerted"):
                self._system("WARN", f"{label} yeniden erişilebilir",
                             "Kaynak yeniden yanıt veriyor; kesinti süresindeki kayıtlar bu çalıştırmada tarandı.")
            st.update(last_success=self.now.isoformat(), fail_count=0, alerted=False, last_error="")
            found.extend(got)
        result.scanned = len(found)
        return found

    # --- 2. Aynı CVE'yi tek kayıtta birleştir ----------------------------------------
    @staticmethod
    def merge(findings: list[Finding]) -> list[Finding]:
        by_key: dict[str, Finding] = {}
        for f in findings:
            if f.key in by_key:
                by_key[f.key].merge(f)
            else:
                by_key[f.key] = f
        return list(by_key.values())

    # --- 3. İzleme listesi ----------------------------------------------------------
    def match(self, f: Finding) -> list[str]:
        text = f.text_for_matching(self.config.general.get("match_summary", False))
        if any(p.search(text) for p in self.config.exclude):
            return []
        matched = [w.name for w in self.config.watch if w.match(text)]
        entry = self.state["items"].get(f.key)
        if entry:
            matched = list(dict.fromkeys((entry.get("m") or []) + matched))
        elif not matched and f.fallback_match:
            matched = [f.fallback_match]
        return matched

    # --- 4. KEV + EPSS ile zenginleştir ---------------------------------------------
    def enrich(self, findings: list[Finding]) -> None:
        for f in findings:
            if any(c in self.kev_ids for c in f.cves):
                f.kev = True
                f.exploited = True
        want = sorted({c for f in findings if f.matched and f.epss is None for c in f.cves})[:600]
        scores: dict[str, float] = {}
        for i in range(0, len(want), 100):
            chunk = want[i:i + 100]
            try:
                data = self.http.get_json(EPSS_URL, params={"cve": ",".join(chunk)})
            except (HttpError, ValueError) as e:
                log.warning("EPSS alınamadı: %s", e)
                break
            for row in data.get("data") or []:
                try:
                    scores[row["cve"].upper()] = float(row["epss"])
                except (KeyError, TypeError, ValueError):
                    pass
        for f in findings:
            vals = [scores[c] for c in f.cves if c in scores]
            if vals:
                f.epss = max(vals + ([f.epss] if f.epss is not None else []))

    # --- 5. Öncelik -----------------------------------------------------------------
    def prioritize(self, f: Finding) -> str:
        pr = self.config.priority
        if not f.matched:
            if f.kev and pr["kev_notify_all"]:
                return "P2"  # izleme listesi dışı; f.matched boş kalır (kalıcı eşleşme sayılmaz)
            if f.source == "Siber Güvenlik Başkanlığı" and pr["digest_unmatched_tr"]:
                return "P3"
            return "DROP"
        if f.kev or f.exploited:
            p = "P1"
        elif (f.severity == "critical" or (f.cvss or 0) >= pr["cvss_p1"]
              or (f.epss or 0) >= pr["epss_p1"]):
            p = "P1"
        elif (f.severity == "high" or (f.cvss or 0) >= pr["cvss_p2"]
              or (f.epss or 0) >= pr["epss_p2"]):
            p = "P2"
        else:
            p = "P3"
        if _rank(f.hint_priority) > _rank(p):
            p = f.hint_priority
        signal = f.kev or f.exploited or (f.epss or 0) >= pr["epss_p2"]
        if f.cap_priority and not signal and _rank(p) > _rank(f.cap_priority):
            p = f.cap_priority
        for w in self.config.watch:
            if w.name in f.matched and _rank(w.min_priority) > _rank(p):
                p = w.min_priority
        return p

    # --- Ana akış -------------------------------------------------------------------
    def run(self, only: set[str] | None = None) -> RunResult:
        result = RunResult()
        bootstrap = not self.state.get("created")
        findings = self.merge(self.collect(result, only))
        for f in findings:
            f.matched = self.match(f)
        self.enrich(findings)

        items = self.state["items"]
        patch_notes: list[tuple[Finding, list[str]]] = []
        for f in findings:
            f.priority = self.prioritize(f)
            entry = items.get(f.key)

            # Daha önce bildirilen CVE'lere yama çıktı mı? (Red Hat errata)
            if f.source == "Red Hat Errata" and self.config.priority["notify_patches"]:
                fixed = [c for c in f.cves if items.get(c, {}).get("n") and not items[c].get("patched")]
                if fixed and not (entry and entry.get("n")):
                    patch_notes.append((f, fixed))

            if entry is None:
                items[f.key] = {"t": self.now.isoformat(), "p": f.priority, "n": "",
                                "m": f.matched, "kev": f.kev, "title": shorten(f.title, 90)}
                if f.priority in ("P1", "P2"):
                    result.instant.append(f)
                elif f.priority == "P3":
                    result.digest.append(f)
                continue

            # Bilinen kayıt: yalnızca öncelik yükseldiyse yeniden bildir.
            notified = entry.get("n") or ""
            if f.priority in ("P1", "P2") and _rank(f.priority) > _rank(notified):
                f.reason = self._escalation_reason(entry, f)
                result.instant.append(f)
            entry["m"] = f.matched
            entry["kev"] = entry.get("kev") or f.kev
            if _rank(f.priority) > _rank(entry.get("p")):
                entry["p"] = f.priority
        result.findings = findings
        self._fold_related(result)

        if bootstrap:
            self._welcome(result)
        else:
            self._send_instant(result)
            self._send_patches(patch_notes)
            self._check_source_health()
        for f in result.digest:
            if not items[f.key].get("d"):
                items[f.key]["d"] = True
                self.state["digest"].append({
                    "key": f.key, "text": bullet_for(f)[0], "url": f.url,
                    "group": (f.matched or ["Diğer"])[0], "comp": _component(f),
                    "sev": f.severity, "t": self.now.isoformat()})
        stats = self.state.setdefault("stats", {})
        stats["scanned"] = stats.get("scanned", 0) + result.scanned
        stats["instant"] = stats.get("instant", 0) + result.sent
        stats.setdefault("since", self.now.isoformat())
        if bootstrap:
            self.state["created"] = self.now.isoformat()
            self.state["last_digest"] = self.now.isoformat()  # ilk özet ertesi gün
        return result

    def _fold_related(self, result: RunResult) -> None:
        """Aynı açığı anlatan duyuru/haberleri (SGB, THN …) CVE mesajına bağlantı olarak ekler.

        Exchange 0-day'i CISA KEV, SGB ve haber sitelerinden aynı anda gelir: tek mesaj yeter.
        """
        items = self.state["items"]
        by_cve = {f.key: f for f in result.instant if f.key.startswith("CVE-")}
        keep = []
        for f in result.instant:
            if f.kind in ("advisory", "news") and f.source != "Red Hat Errata" and f.cves:
                host = next((by_cve[c] for c in f.cves if c in by_cve), None)
                if host is not None:
                    host.links.setdefault(f.source, f.url)
                    if f.source not in host.sources:
                        host.sources.append(f.source)
                    if host.cvss is None and f.cvss is not None:
                        host.cvss = f.cvss
                    items[f.key]["n"] = f.priority
                    continue
                if all(items.get(c, {}).get("n") for c in f.cves):
                    result.digest.append(f)  # CVE'ler zaten bildirildi; Türkçe/haber kaydı özete
                    continue
            keep.append(f)
        result.instant = keep

    def _escalation_reason(self, entry: dict, f: Finding) -> str:
        if not entry.get("n") and _rank(entry.get("p")) >= _rank(f.priority):
            return ""  # önceki gönderim başarısızdı; yeniden deneme
        if f.kev and not entry.get("kev"):
            return "CISA KEV listesine eklendi — artık aktif olarak istismar ediliyor"
        old = entry.get("n") or entry.get("p") or "DROP"
        label = {"P3": "günlük özet", "DROP": "izlenmiyordu", "": "bildirilmemişti"}.get(old, old)
        extra = f" (EPSS %{f.epss * 100:.0f})" if (f.epss or 0) >= 0.01 else ""
        return f"Öncelik yükseldi: {label} → {f.priority}{extra}"

    # --- Gönderim -------------------------------------------------------------------
    def _mark(self, f: Finding) -> None:
        e = self.state["items"][f.key]
        e["n"] = f.priority if _rank(f.priority) > _rank(e.get("n")) else e.get("n")

    @staticmethod
    def _units(findings: list[Finding]) -> list[tuple[Finding, list[Finding]]]:
        """Aynı paket için farklı RHEL akışlarına çıkan RHSA'ları tek birimde toplar; önem sırasına dizer."""
        units: list[tuple[Finding, list[Finding]]] = []
        groups: dict[tuple, list[Finding]] = {}
        for f in findings:
            if f.source == "Red Hat Errata" and not f.reason:
                groups.setdefault((f.priority, tuple(f.packages[:3])), []).append(f)
            else:
                units.append((f, [f]))
        for members in groups.values():
            units.append((members[0], members))
        units.sort(key=lambda u: (-_rank(u[0].priority), not u[0].kev, -(u[0].cvss or 0), -(u[0].epss or 0)))
        return units

    @staticmethod
    def _unit_bullet(lead: Finding, members: list[Finding]) -> tuple[str, str]:
        text = bullet_for(lead)[0]
        if len(members) > 1:
            tag = f"[{', '.join(lead.matched[:2])}] " if lead.matched else ""
            text = f"{tag}{', '.join(lead.packages[:2])} güncellemesi: {len(members)} RHSA ({lead.key} …)"
        return (f"{lead.priority} · {text}", lead.url)

    def _send_instant(self, result: RunResult) -> None:
        units = self._units(result.instant)
        limit = int(self.config.general["max_instant_per_run"])
        head, rest = units[:limit], units[limit:]
        for lead, members in head:
            m = finding_message(lead) if len(members) == 1 else errata_group_message(members)
            if dispatch(self.notifiers, m):
                for f in members:
                    self._mark(f)
                result.sent += len(members)
        if rest:
            p1 = sum(1 for lead, _ in rest if lead.priority == "P1")
            bullets = [self._unit_bullet(lead, members) for lead, members in rest[:40]]
            m = Message(level="P1" if p1 else "P2", title=f"+{len(rest)} ek bulgu",
                        subtitle=f"Bu çalıştırmada çok sayıda bulgu çıktı; ilk {limit} tanesi ayrı "
                                 f"mesaj olarak gönderildi, kalanlar aşağıda ({p1} kritik).",
                        bullets=bullets)
            if dispatch(self.notifiers, m):
                for _, members in rest:
                    for f in members:
                        self._mark(f)
                    result.sent += len(members)

    def _send_patches(self, notes: list[tuple[Finding, list[str]]]) -> None:
        items = self.state["items"]
        for f, fixed in notes:
            m = Message(level="PATCH", title=f.key, subtitle=shorten(f.title, 200), url=f.url,
                        fields=[("Daha önce bildirilen", ", ".join(fixed[:10])),
                                ("Önem", f.vendor_severity or "-"),
                                ("Etkilenen", "; ".join(f.products[:5])),
                                ("Yayın", local(f.published))],
                        links=[("Red Hat Errata", f.url)])
            if dispatch(self.notifiers, m):
                for c in fixed:
                    items[c]["patched"] = f.key
                items[f.key]["n"] = items[f.key].get("n") or "P2"

    def _welcome(self, result: RunResult) -> None:
        """İlk çalıştırma: geçmişi tek tek göndermek yerine tek bir özet mesajı."""
        for f in result.instant:
            self._mark(f)
        units = self._units(result.instant)
        hours = int(self.lookback.total_seconds() // 3600)
        p1 = sum(1 for f in result.instant if f.priority == "P1")
        m = Message(
            level="INFO", title="Zafiyet Radarı devrede",
            subtitle=(f"Son {hours} saatte {result.scanned} kayıt tarandı; izleme listenize uyan "
                      f"{len(result.instant)} önemli bulgu ({p1} kritik) ve {len(result.digest)} "
                      f"düşük öncelikli bulgu var. Bundan sonra yeni bulgular çıktıkça anında gelecek."),
            fields=[("İzlenen", ", ".join(w.name for w in self.config.watch[:25]) or "-")],
            bullets=[self._unit_bullet(lead, members) for lead, members in units[:15]])
        if result.errors:
            m.fields.append(("Erişilemeyen kaynak", ", ".join(result.errors)))
        dispatch(self.notifiers, m)
        result.sent = len(result.instant)

    def _check_source_health(self) -> None:
        threshold = int(self.config.general["source_failure_alert_after"])
        for name, label, _ in registry():
            st = self.state["sources"].get(name) or {}
            if st.get("fail_count", 0) >= threshold and not st.get("alerted"):
                self._system("WARN", f"{label} erişilemiyor",
                             f"Kaynak art arda {st['fail_count']} çalıştırmadır yanıt vermiyor. "
                             f"Son hata: {st.get('last_error', '')}")
                st["alerted"] = True

    def _system(self, level: str, title: str, text: str) -> None:
        dispatch(self.notifiers, Message(level=level, title=title, subtitle=text))

    # --- Günlük özet ------------------------------------------------------------------
    def digest_due(self) -> bool:
        """general.digest_time (TSİ, ör. "09:00") geçtiyse ve bugün özet gönderilmediyse True."""
        t = str(self.config.general.get("digest_time") or "").strip()
        if not t:
            return False
        hh, mm = (int(x) for x in t.split(":"))
        now_local = self.now.astimezone(TZ)
        if (now_local.hour, now_local.minute) < (hh, mm):
            return False
        last = self.state.get("last_digest")
        return not last or datetime.fromisoformat(last).astimezone(TZ).date() < now_local.date()

    def digest(self) -> bool:
        pending = self.state.get("digest", [])
        stats = self.state.get("stats", {})
        since = stats.get("since")
        groups: dict[str, list[dict]] = {}
        for d in pending:
            groups.setdefault(d.get("group") or "Diğer", []).append(d)
        bullets = []
        for g in sorted(groups, key=lambda k: -len(groups[k])):
            # Aynı bileşenden çok kayıt (ör. 130 kernel CVE'si) tek satıra indirilir.
            comps: dict[str, list[dict]] = {}
            for d in groups[g]:
                comps.setdefault(d.get("comp") or d["key"], []).append(d)
            shown = 0
            for comp, ds in sorted(comps.items(), key=lambda kv: -len(kv[1])):
                if shown >= 12:
                    bullets.append((f"[{g}] … +{sum(len(v) for v in comps.values()) - shown} kayıt daha", ""))
                    break
                if len(ds) >= 4:
                    keys = ", ".join(d["key"] for d in ds[:3])
                    bullets.append((f"[{g}] {comp}: {len(ds)} yeni kayıt ({keys} …)", ""))
                else:
                    bullets.extend((d["text"], d.get("url", "")) for d in ds)
                shown += len(ds)
        period = f"{local(datetime.fromisoformat(since))} – {local(self.now)}" if since else local(self.now)
        m = Message(
            level="P3", title="Günlük özet",
            subtitle=(f"{period}: {stats.get('scanned', 0)} kayıt tarandı, "
                      f"{stats.get('instant', 0)} anlık bildirim gönderildi, "
                      f"{len(pending)} düşük öncelikli eşleşme."),
            bullets=bullets[:60])
        if not pending:
            m.subtitle += " Özetlenecek yeni düşük öncelikli bulgu yok."
        ok = dispatch(self.notifiers, m, digest=True)
        if ok:
            self.state["digest"] = []
            self.state["stats"] = {"since": self.now.isoformat()}
            self.state["last_digest"] = self.now.isoformat()
        return ok
