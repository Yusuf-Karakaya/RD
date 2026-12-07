"""Küçük HTTP istemcisi: yalnızca standart kütüphane, yeniden deneme ve proxy desteği.

urllib, HTTPS_PROXY / NO_PROXY ortam değişkenlerini kendiliğinden kullanır; kurumsal
CA paketi için SSL_CERT_FILE ayarlanabilir.
"""

from __future__ import annotations

import json
import logging
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

from . import __version__

log = logging.getLogger(__name__)

USER_AGENT = f"vuln-radar/{__version__} (security advisory monitor)"


class HttpError(Exception):
    def __init__(self, url: str, status: int | None, message: str):
        super().__init__(f"{url}: {status or ''} {message}".strip())
        self.url = url
        self.status = status


@dataclass
class Response:
    status: int
    body: bytes
    headers: dict = field(default_factory=dict)

    def json(self):
        return json.loads(self.body.decode("utf-8"))

    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


class Http:
    """Yeniden denemeli GET/POST. Testlerde `transport` ile sahte yanıt verilebilir."""

    def __init__(self, timeout: float = 30.0, retries: int = 3, transport=None):
        self.timeout = timeout
        self.retries = retries
        self.transport = transport  # callable(method, url, headers, data) -> Response

    def request(self, method: str, url: str, *, params: dict | None = None,
                headers: dict | None = None, data: bytes | None = None,
                ok_statuses: tuple = (200,)) -> Response:
        if params:
            sep = "&" if "?" in url else "?"
            url = url + sep + urllib.parse.urlencode(params, safe=",:")
        hdrs = {"User-Agent": USER_AGENT, "Accept": "*/*"}
        hdrs.update(headers or {})

        if self.transport is not None:
            resp = self.transport(method, url, hdrs, data)
            if resp.status not in ok_statuses:
                raise HttpError(url, resp.status, "unexpected status")
            return resp

        last_exc: Exception | None = None
        for attempt in range(self.retries):
            req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    resp = Response(r.status, r.read(), {k.lower(): v for k, v in r.headers.items()})
            except urllib.error.HTTPError as e:
                body = e.read() if hasattr(e, "read") else b""
                resp = Response(e.code, body, {k.lower(): v for k, v in (e.headers or {}).items()})
            except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as e:
                last_exc = e
                log.debug("ağ hatası (%s/%s) %s: %s", attempt + 1, self.retries, url, e)
                time.sleep(min(2 ** attempt * 2, 20))
                continue

            if resp.status in ok_statuses:
                return resp
            if resp.status in (429, 500, 502, 503, 504) and attempt + 1 < self.retries:
                wait = _retry_after(resp.headers.get("retry-after"), default=2 ** attempt * 3)
                log.debug("HTTP %s, %ss sonra tekrar: %s", resp.status, wait, url)
                time.sleep(wait)
                continue
            raise HttpError(url, resp.status, resp.body[:200].decode("utf-8", "replace"))
        raise HttpError(url, None, f"ağ hatası: {last_exc}")

    def get(self, url: str, **kw) -> Response:
        return self.request("GET", url, **kw)

    def get_json(self, url: str, **kw):
        return self.get(url, **kw).json()

    def post_json(self, url: str, payload, headers: dict | None = None,
                  ok_statuses: tuple = (200, 201, 202, 204)) -> Response:
        h = {"Content-Type": "application/json"}
        h.update(headers or {})
        return self.request("POST", url, headers=h, data=json.dumps(payload).encode("utf-8"),
                            ok_statuses=ok_statuses)


def _retry_after(value: str | None, default: float) -> float:
    try:
        return min(float(value), 60.0) if value else default
    except ValueError:
        return default
