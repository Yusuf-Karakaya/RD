"""Kalıcı durum: hangi bulgu görüldü/bildirildi, kaynak imleçleri, günlük özet kuyruğu."""

from __future__ import annotations

import json
import os
import tempfile
from datetime import timedelta
from pathlib import Path

from .models import parse_dt, utcnow

KEEP_NOTIFIED_DAYS = 90
KEEP_OTHER_DAYS = 10


def empty_state() -> dict:
    return {"version": 1, "created": "", "sources": {}, "items": {}, "digest": [],
            "stats": {}, "last_digest": ""}


def load_state(path: str) -> dict:
    p = Path(path)
    if not p.exists():
        return empty_state()
    with open(p, encoding="utf-8") as fh:
        data = json.load(fh)
    base = empty_state()
    base.update(data)
    return base


def save_state(path: str, state: dict) -> None:
    prune(state)
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=p.parent, prefix=".state-", suffix=".json")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(state, fh, ensure_ascii=False, separators=(",", ":"))
    os.replace(tmp, p)


def prune(state: dict) -> None:
    now = utcnow()
    keep = {}
    for k, v in state.get("items", {}).items():
        seen = parse_dt(v.get("t")) or now
        days = KEEP_NOTIFIED_DAYS if v.get("n") else KEEP_OTHER_DAYS
        if now - seen < timedelta(days=days):
            keep[k] = v
    state["items"] = keep
    state["digest"] = state.get("digest", [])[-500:]
