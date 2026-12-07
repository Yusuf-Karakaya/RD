"""Veri kaynakları. Her toplayıcı `collect(ctx) -> list[Finding]` imzasına sahiptir."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable

from ..config import Config
from ..http import Http


@dataclass
class SourceContext:
    http: Http
    config: Config
    cfg: dict                 # bu kaynağa ait ayarlar
    since: datetime           # son başarılı çalıştırma (ya da ilk çalıştırmada geriye bakış)
    now: datetime
    state: dict = field(default_factory=dict)   # kaynağa özel kalıcı durum (ETag vb.)
    known: Callable[[str], bool] = lambda key: False
    kev_ids: set = field(default_factory=set)


def registry():
    from . import feeds, ghsa, kev, nvd, redhat, sgb

    # Sıra önemlidir: KEV önce çalışır, diğerleri KEV kümesini kullanır.
    return [
        ("kev", "CISA KEV", kev.collect),
        ("redhat", "Red Hat CVE", redhat.collect_cves),
        ("redhat_errata", "Red Hat Errata", redhat.collect_errata),
        ("sgb", "Siber Güvenlik Başkanlığı (USOM)", sgb.collect),
        ("nvd", "NVD", nvd.collect),
        ("ghsa", "GitHub Advisory", ghsa.collect),
        ("feeds", "RSS/Atom akışları", feeds.collect),
    ]
