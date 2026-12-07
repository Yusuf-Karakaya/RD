"""Yapılandırma: TOML dosyası + gizli bilgiler için ortam değişkenleri."""

from __future__ import annotations

import copy
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

try:  # Python 3.11+
    import tomllib  # type: ignore
except ModuleNotFoundError:  # Python 3.9/3.10 (RHEL 9 varsayılanı) için: pip install tomli
    try:
        import tomli as tomllib  # type: ignore
    except ModuleNotFoundError:  # pragma: no cover
        tomllib = None

DEFAULTS: dict = {
    "general": {
        "state_file": "state/state.json",
        "initial_lookback_hours": 24,
        "max_instant_per_run": 8,
        "display_timezone": "Europe/Istanbul",
        "source_failure_alert_after": 6,   # art arda bu kadar hata → uyarı mesajı
        "match_summary": False,            # açıklama metninde de izleme listesi ara (daha gürültülü)
        "digest_time": "09:00",            # günlük özet saati (TSİ); "" → yalnızca `digest` komutuyla
    },
    "priority": {
        "epss_p1": 0.50,          # izleme listesindeki bir CVE için EPSS ≥ 0.50 → P1
        "epss_p2": 0.10,
        "cvss_p1": 9.0,
        "cvss_p2": 7.0,
        "kev_notify_all": True,   # CISA KEV'e eklenen her açık en az P2
        "notify_patches": True,   # daha önce bildirilen CVE'ye yama çıkınca haber ver
        "digest_unmatched_tr": True,  # eşleşmeyen SGB/USOM bildirimleri günlük özete
    },
    "sources": {
        "redhat": {"enabled": True, "min_severity": "important", "max_details_per_run": 200,
                   "overlap_days": 3, "important_priority": "P3"},
        "redhat_errata": {"enabled": True, "min_severity": "important", "overlap_days": 2,
                          "important_priority": ""},
        "kev": {"enabled": True},
        "nvd": {"enabled": True, "overlap_hours": 12},
        "ghsa": {"enabled": True, "min_severity": "medium", "overlap_hours": 12},
        "sgb": {"enabled": True, "max_pages": 5},
        "feeds": {"enabled": True},
    },
    "filters": {"exclude": []},
    "watch": [],
    "feeds": [],
}

REDHAT_SEVERITIES = ["low", "moderate", "important", "critical"]


@dataclass
class WatchItem:
    name: str
    patterns: list[re.Pattern]
    min_priority: str = ""

    def match(self, text: str) -> bool:
        return any(p.search(text) for p in self.patterns)


@dataclass
class Config:
    raw: dict
    watch: list[WatchItem] = field(default_factory=list)
    exclude: list[re.Pattern] = field(default_factory=list)
    path: str = ""

    @property
    def general(self) -> dict:
        return self.raw["general"]

    @property
    def priority(self) -> dict:
        return self.raw["priority"]

    def source(self, name: str) -> dict:
        return self.raw["sources"].get(name, {})

    @property
    def feeds(self) -> list[dict]:
        return self.raw.get("feeds", [])

    @property
    def state_file(self) -> str:
        return os.environ.get("VULNRADAR_STATE") or self.general["state_file"]


def _deep_merge(base: dict, over: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def compile_pattern(p: str) -> re.Pattern:
    try:
        return re.compile(p, re.I)
    except re.error as e:
        raise ValueError(f"Geçersiz düzenli ifade {p!r}: {e}") from e


def load_config(path: str | None = None) -> Config:
    path = path or os.environ.get("VULNRADAR_CONFIG") or "config.toml"
    data: dict = {}
    if Path(path).exists():
        if tomllib is None:
            raise SystemExit("TOML okuyucu yok: Python 3.11+ kullanın ya da `pip install tomli`.")
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
    elif path != "config.toml":
        raise SystemExit(f"Yapılandırma dosyası bulunamadı: {path}")
    return build_config(data, path)


def build_config(data: dict, path: str = "") -> Config:
    raw = _deep_merge(DEFAULTS, data)
    watch = []
    for w in raw.get("watch", []):
        pats = w.get("patterns") or [re.escape(w["name"])]
        watch.append(WatchItem(w["name"], [compile_pattern(p) for p in pats], w.get("min_priority", "")))
    exclude = [compile_pattern(p) for p in raw.get("filters", {}).get("exclude", [])]
    return Config(raw=raw, watch=watch, exclude=exclude, path=path)


def env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()
