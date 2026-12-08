"""Çevrimdışı testler: gerçek API yanıtlarından kırpılmış örnekler (tests/fixtures) kullanılır.

Çalıştırma:  python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import base64
import copy
import json
import os
import sys
import threading
import unittest
import urllib.parse
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock
import logging

logging.disable(logging.CRITICAL)

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vulnradar.config import build_config, load_config  # noqa: E402
from vulnradar.engine import Engine  # noqa: E402
from vulnradar.formatting import Message, to_markdown, to_telegram_html  # noqa: E402
from vulnradar.http import Http, HttpError, Response  # noqa: E402
from vulnradar.notifiers import Notifier, build_notifiers, dispatch  # noqa: E402
from vulnradar.sources import SourceContext, feeds, ghsa, kev, nvd, redhat, sgb  # noqa: E402
from vulnradar.state import empty_state, load_state, save_state  # noqa: E402

FX = ROOT / "tests" / "fixtures"
NOW = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)


def fx(name: str) -> bytes:
    return (FX / name).read_bytes()


class FakeTransport:
    """URL → fixture eşlemesi. Testler `overrides` ile yanıtları değiştirebilir."""

    def __init__(self, overrides: dict | None = None, epss: dict | None = None):
        self.overrides = overrides or {}
        self.epss = epss or {}
        self.calls: list[str] = []

    def __call__(self, method, url, headers, data):
        self.calls.append(url)
        for prefix, value in self.overrides.items():
            if url.startswith(prefix):
                if isinstance(value, Exception):
                    raise value
                if isinstance(value, Response):
                    return value
                return Response(200, value if isinstance(value, bytes) else json.dumps(value).encode())
        if url.startswith("https://access.redhat.com/hydra/rest/securitydata/cve.json"):
            return Response(200, fx("redhat_cve_list.json") if "page=1" in url else b"[]")
        if url.startswith("https://access.redhat.com/hydra/rest/securitydata/cve/"):
            name = url.rsplit("/", 1)[-1].replace(".json", "")
            p = FX / f"redhat_cve_{name}.json"
            if not p.exists():
                return Response(404, b"not found")
            if name == "CVE-2026-145913":  # API'nin çift kodlanmış JSON davranışı
                return Response(200, json.dumps(p.read_text()).encode())
            return Response(200, p.read_bytes())
        if url.startswith("https://access.redhat.com/hydra/rest/securitydata/csaf.json"):
            return Response(200, fx("redhat_csaf_list.json") if "page=1" in url else b"[]")
        if url.startswith(kev.URL):
            return Response(200, fx("kev.json"), {"etag": '"v1"'})
        if url.startswith(nvd.URL):
            return Response(200, fx("nvd.json"))
        if url.startswith(ghsa.URL):
            return Response(200, fx("ghsa.json"))
        if url.startswith(sgb.API):
            return Response(200, fx("sgb.json"))
        if url.startswith("https://api.first.org/data/v1/epss"):
            from urllib.parse import parse_qs, urlparse
            cves = parse_qs(urlparse(url).query).get("cve", [""])[0].split(",")
            rows = [{"cve": c, "epss": str(self.epss.get(c, 0.001))} for c in cves if c]
            return Response(200, json.dumps({"data": rows}).encode())
        if "jenkins" in url:
            return Response(200, fx("jenkins.xml"))
        if "k8s" in url:
            return Response(200, fx("k8s.json"))
        if "news" in url:
            return Response(200, fx("news.atom"))
        return Response(404, b"")


class Recorder(Notifier):
    name = "recorder"

    def __init__(self, fail: bool = False):
        super().__init__(Http())
        self.messages: list[Message] = []
        self.fail = fail

    def send(self, m, digest=False):
        if self.fail:
            raise HttpError("x", 500, "down")
        self.messages.append(m)

    def headlines(self):
        return [m.headline for m in self.messages]


TEST_FEEDS = [
    {"name": "Jenkins Security", "url": "https://jenkins.example/rss.xml", "type": "vendor", "product": "Jenkins"},
    {"name": "Kubernetes CVE Feed", "url": "https://k8s.example/feed.json", "type": "vendor", "product": "Kubernetes"},
    {"name": "Example News", "url": "https://news.example/atom", "type": "news"},
]


def make_config(**over):
    cfg = load_config(str(ROOT / "config.toml"))
    raw = copy.deepcopy(cfg.raw)
    raw["feeds"] = TEST_FEEDS
    for k, v in over.items():
        raw.setdefault(k, {}).update(v)
    return build_config(raw)


def engine(state, transport=None, notifier=None, config=None, now=NOW):
    http = Http(transport=transport or FakeTransport())
    return Engine(config or make_config(), state, http, [notifier or Recorder()], now=now)


def ready_state():
    s = empty_state()
    s["created"] = (NOW - timedelta(days=1)).isoformat()
    for name in ("kev", "redhat", "redhat_errata", "sgb", "nvd", "ghsa", "feeds"):
        s["sources"][name] = {"last_success": (NOW - timedelta(hours=12)).isoformat()}
    return s


def ctx_for(cfg_name: str, transport=None, since=NOW - timedelta(days=1)):
    cfg = make_config()
    return SourceContext(http=Http(transport=transport or FakeTransport()), config=cfg,
                         cfg=cfg.source(cfg_name), since=since, now=NOW)


# ---------------------------------------------------------------------------------------

class SourceTests(unittest.TestCase):
    def test_redhat_cves(self):
        out = redhat.collect_cves(ctx_for("redhat"))
        keys = {f.key: f for f in out}
        self.assertNotIn("CVE-2026-145922", keys, "moderate kayıt süzülmeli")
        crit = keys["CVE-2026-116375"]
        self.assertEqual(crit.severity, "critical")
        self.assertEqual(crit.title.count("mbedtls:"), 1, "tekrarlanan bileşen öneki temizlenmeli")
        self.assertEqual(crit.cap_priority, "")
        kern = keys["CVE-2026-145913"]  # çift kodlanmış JSON ayrıntısı
        self.assertEqual(kern.cap_priority, "P3")
        self.assertTrue(any("Red Hat Enterprise Linux" in p for p in kern.products), kern.products)
        self.assertEqual(keys["CVE-2026-145899"].fallback_match, "Red Hat", "ayrıntısı yoksa genel etiket")

    def test_redhat_errata(self):
        out = redhat.collect_errata(ctx_for("redhat_errata"))
        k = next(f for f in out if f.key == "RHSA-2026:109149")
        self.assertEqual(k.packages[0], "kernel")
        self.assertIn("Red Hat Enterprise Linux 9 (el9_4)", k.products)
        self.assertEqual(k.url, "https://access.redhat.com/errata/RHSA-2026:109149")
        self.assertEqual(redhat.infer_products(["kernel-0:5.14.0-1.el9_4.src", "x-1-1.rhaos4.16.el9.src"]),
                         ["Red Hat Enterprise Linux 9 (el9_4)", "OpenShift Container Platform 4.16"])

    def test_kev_etag(self):
        ctx = ctx_for("kev", since=datetime(2026, 12, 7, 6, tzinfo=timezone.utc))  # −2 gün örtüşme
        out = kev.collect(ctx)
        self.assertEqual([f.key for f in out], ["CVE-2026-145693"])
        self.assertTrue(out[0].kev)
        self.assertEqual(ctx.state["etag"], '"v1"')
        # Katalog değişmediyse (304) CVE kümesi durumdan gelir.
        ctx2 = ctx_for("kev", transport=FakeTransport({kev.URL: Response(304, b"")}))
        ctx2.state = ctx.state
        self.assertEqual(kev.collect(ctx2), [])
        self.assertIn("CVE-2026-145693", ctx2.kev_ids)

    def test_nvd(self):
        out = {f.key: f for f in nvd.collect(ctx_for("nvd"))}
        self.assertEqual(out["CVE-2026-900002"].cvss, 8.8)
        self.assertIn("Jenkins Project Jenkins Example Plugin", out["CVE-2026-900002"].products)
        self.assertEqual(out["CVE-2026-900001"].cap_priority, "P3", "Red Hat CNA kaydı Red Hat politikasına uyar")
        self.assertEqual(out["CVE-2026-900003"].cap_priority, "")

    def test_ghsa(self):
        out = ghsa.collect(ctx_for("ghsa"))
        self.assertEqual(len(out), 1, "düşük önem süzülmeli")
        a = out[0]
        self.assertEqual((a.key, a.severity, a.cvss, a.epss), ("CVE-2026-900010", "critical", 9.1, 0.02))
        self.assertIn("go/github.com/argoproj/argo-cd/v3", a.packages)

    def test_sgb(self):
        out = {f.key: f for f in sgb.collect(ctx_for("sgb", since=datetime(2026, 12, 7, tzinfo=timezone.utc)))}
        ex = out["SGB:TR-26-1707"]
        self.assertEqual(ex.cvss, 9.3)
        self.assertTrue(ex.exploited, "‘istismar edildiği tespit edilmiş’ ifadesi yakalanmalı")
        self.assertIn("CVE-2026-145693", ex.cves)
        self.assertIn("Microsoft Exchange Server", ex.products)
        self.assertEqual(out["SGB:TR-26-1705"].products[0], "RabbitMQ")
        self.assertTrue(ex.url.endswith("/guvenlik-bildirimleri/detay/tr-26-1707"))

    def test_feeds(self):
        out = {f.title: f for f in feeds.collect(ctx_for("feeds", since=NOW - timedelta(hours=6)))}
        z = out["Critical zero-day in OpenShift router actively exploited"]
        self.assertEqual((z.kind, z.hint_priority, z.url), ("news", "P2", "https://news.example/1"))
        self.assertEqual(out["Weekly recap: Kubernetes tips"].hint_priority, "P3")
        self.assertNotIn("Old OpenShift story", out, "eski kayıtlar atlanmalı")
        k8s = out["kube-apiserver privilege escalation"]
        self.assertEqual((k8s.kind, k8s.products), ("advisory", ["Kubernetes"]))


class EngineTests(unittest.TestCase):
    def test_bootstrap_sends_single_welcome(self):
        rec = Recorder()
        st = empty_state()
        res = engine(st, notifier=rec).run()
        self.assertEqual(len(rec.messages), 1)
        self.assertIn("Zafiyet Radarı devrede", rec.messages[0].headline)
        self.assertTrue(st["created"])
        self.assertTrue(res.instant)
        self.assertTrue(all(st["items"][f.key]["n"] for f in res.instant))

    def test_priorities_grouping_and_folding(self):
        rec = Recorder()
        st = ready_state()
        res = engine(st, notifier=rec).run()
        p = {f.key: f.priority for f in res.findings}
        self.assertEqual(p["CVE-2026-116375"], "P1", "Red Hat Critical")
        self.assertEqual(p["CVE-2026-145913"], "P3", "Red Hat Important kernel → özet")
        self.assertEqual(p["CVE-2026-900001"], "DROP", "masaüstü paketi (GStreamer) dışlanır")
        self.assertEqual(p["CVE-2026-900002"], "P2", "Jenkins, CVSS 8.8")
        self.assertEqual(p["CVE-2026-900003"], "DROP", "yalnız açıklamada geçen Docker/sudo eşleşme sayılmaz")
        self.assertEqual(p["CVE-2026-900010"], "P1", "Argo CD kritik (GHSA)")
        self.assertEqual(p["CVE-2026-145693"], "P2", "KEV: listede olmasa da bildirilir")
        self.assertEqual(p["RHSA-2026:109268"], "DROP", "Xwayland errata dışlanır")

        heads = "\n".join(rec.headlines())
        self.assertIn("kernel güvenlik güncellemesi (3 RHSA)", heads, "aynı paketin RHSA'ları tek mesaj")
        self.assertNotIn("TR-26-1707", heads, "SGB bildirimi KEV mesajına katlanmalı")
        kev_msg = next(m for m in rec.messages if m.title == "CVE-2026-145693")
        self.assertIn("Siber Güvenlik Başkanlığı", dict(kev_msg.links))
        self.assertTrue(all(f.key in st["items"] for f in res.findings))

        # Aynı veriyle ikinci çalıştırma: tekrar bildirim yok.
        rec2 = Recorder()
        engine(st, notifier=rec2, now=NOW + timedelta(minutes=30)).run()
        self.assertEqual(rec2.messages, [])

    def test_escalation_when_added_to_kev(self):
        st = ready_state()
        engine(st, notifier=Recorder()).run()
        self.assertEqual(st["items"]["CVE-2026-145913"]["n"], "")  # özete düşmüştü
        kev_data = json.loads(fx("kev.json"))
        kev_data["vulnerabilities"].append(dict(kev_data["vulnerabilities"][-1], cveID="CVE-2026-145913",
                                                vendorProject="Linux", product="Kernel"))
        rec = Recorder()
        engine(st, transport=FakeTransport({kev.URL: kev_data}), notifier=rec,
               now=NOW + timedelta(hours=1)).run()
        msg = next(m for m in rec.messages if m.title == "CVE-2026-145913")
        self.assertEqual(msg.level, "P1")
        self.assertIn("CISA KEV listesine eklendi", dict(msg.fields)["Neden"])

    def test_epss_lifts_priority(self):
        st = ready_state()
        res = engine(st, transport=FakeTransport(epss={"CVE-2026-145913": 0.62}), notifier=Recorder()).run()
        self.assertEqual({f.key: f.priority for f in res.findings}["CVE-2026-145913"], "P1")

    def test_patch_notice(self):
        st = ready_state()
        st["items"]["CVE-2026-71199"] = {"t": NOW.isoformat(), "p": "P2", "n": "P2", "m": ["RHEL"]}
        csaf = json.loads(fx("redhat_csaf_list.json"))
        for x in csaf:
            if x["RHSA"] == "RHSA-2026:109229":
                x["CVEs"].append("CVE-2026-71199")
        rec = Recorder()
        engine(st, transport=FakeTransport({"https://access.redhat.com/hydra/rest/securitydata/csaf.json?after": csaf}),
               notifier=rec).run()
        patch = [m for m in rec.messages if m.level == "PATCH"]
        self.assertEqual(len(patch), 1)
        self.assertIn("CVE-2026-71199", dict(patch[0].fields)["Daha önce bildirilen"])
        self.assertEqual(st["items"]["CVE-2026-71199"]["patched"], "RHSA-2026:109229")

    def test_failed_send_is_retried(self):
        st = ready_state()
        engine(st, notifier=Recorder(fail=True)).run()
        self.assertEqual(st["items"]["CVE-2026-116375"]["n"], "")
        rec = Recorder()
        engine(st, notifier=rec, now=NOW + timedelta(minutes=30)).run()
        msg = next(m for m in rec.messages if m.title == "CVE-2026-116375")
        self.assertNotIn("Neden", dict(msg.fields), "yeniden deneme 'öncelik yükseldi' sayılmamalı")

    def test_flood_control(self):
        st = ready_state()
        rec = Recorder()
        cfg = make_config(general={"max_instant_per_run": 2})
        engine(st, notifier=rec, config=cfg).run()
        self.assertEqual(len(rec.messages), 3)
        self.assertRegex(rec.messages[-1].headline, r"\+\d+ ek bulgu")
        self.assertTrue(all(v["n"] for v in st["items"].values() if v["p"] in ("P1", "P2")))

    def test_source_failure_alert_once(self):
        st = ready_state()
        cfg = make_config(general={"source_failure_alert_after": 2})
        t = FakeTransport({nvd.URL: HttpError(nvd.URL, 503, "down")})
        recs = []
        for i in range(3):
            r = Recorder()
            engine(st, transport=t, notifier=r, config=cfg, now=NOW + timedelta(minutes=30 * i)).run()
            recs.append([m.headline for m in r.messages if m.level == "WARN"])
        self.assertEqual(recs[0], [])
        self.assertEqual(len(recs[1]), 1)
        self.assertIn("NVD erişilemiyor", recs[1][0])
        self.assertEqual(recs[2], [], "uyarı bir kez gönderilmeli")
        self.assertEqual(st["sources"]["nvd"]["last_success"], (NOW - timedelta(hours=12)).isoformat(),
                         "hatalı kaynağın imleci ilerlememeli (kesinti sonrası boşluk taranır)")

    def test_digest_aggregates_and_clears(self):
        st = ready_state()
        engine(st, notifier=Recorder()).run()
        self.assertTrue(st["digest"])
        rec = Recorder()
        self.assertTrue(engine(st, notifier=rec).digest())
        m = rec.messages[0]
        self.assertEqual(m.title, "Günlük özet")
        self.assertTrue(any("kernel" in t for t, _ in m.bullets), m.bullets)
        self.assertEqual(st["digest"], [])

    def test_digest_due_once_per_day(self):
        st = ready_state()
        st["last_digest"] = (NOW - timedelta(days=1)).isoformat()
        before = engine(st, now=datetime(2026, 12, 7, 5, 59, tzinfo=timezone.utc))  # 08:59 TSİ
        self.assertFalse(before.digest_due())
        at = engine(st, notifier=Recorder(), now=datetime(2026, 12, 7, 6, 5, tzinfo=timezone.utc))
        self.assertTrue(at.digest_due())
        at.digest()
        self.assertFalse(engine(st, now=datetime(2026, 12, 7, 15, 0, tzinfo=timezone.utc)).digest_due())
        self.assertTrue(engine(st, now=datetime(2026, 12, 8, 6, 30, tzinfo=timezone.utc)).digest_due())

    def test_bootstrap_postpones_first_digest(self):
        st = empty_state()
        e = engine(st, notifier=Recorder(), now=datetime(2026, 12, 7, 9, 0, tzinfo=timezone.utc))
        e.run()
        self.assertFalse(e.digest_due())

    def test_state_roundtrip(self):
        st = ready_state()
        engine(st, notifier=Recorder()).run()
        path = Path(os.environ.get("TMPDIR", "/tmp")) / f"vr-test-{os.getpid()}" / "state.json"
        save_state(str(path), st)
        self.assertEqual(load_state(str(path))["items"].keys(), st["items"].keys())


class FormattingTests(unittest.TestCase):
    def test_telegram_escapes_and_limits(self):
        m = Message(level="P1", title="CVE-1 <x>", subtitle="a & b",
                    bullets=[(f"satır {i} <b>", "https://e.x/?a=1&b=2") for i in range(400)])
        out = to_telegram_html(m)
        self.assertLessEqual(len(out), 4000)
        self.assertIn("CVE-1 &lt;x&gt;", out)
        self.assertIn("a=1&amp;b=2", out)
        self.assertIn("kısaltıldı", out)

    def test_slack_links(self):
        out = to_markdown(Message(level="P2", title="T", links=[("NVD", "https://n")]), slack=True)
        self.assertIn("<https://n|NVD>", out)


class _Capture(BaseHTTPRequestHandler):
    received: list = []

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        _Capture.received.append((self.path, dict(self.headers), json.loads(body)))
        if self.path.startswith("/bip"):
            reply = {"txnid": "x", "resultcode": 1008 if "fail" in self.path else 0, "description": "x"}
        else:
            reply = {"ok": True}
        self._reply(json.dumps(reply).encode(), "application/json")

    def do_GET(self):
        path, _, query = self.path.partition("?")
        q = {k: v[0] for k, v in urllib.parse.parse_qs(query).items()}
        _Capture.received.append((path, dict(self.headers), q))
        bad = q.get("apikey") == "badkey"
        self._reply(b"<p><b>ERROR</b>: APIKey is invalid</p>" if bad
                    else b"<p>Message queued. You will receive it in a few seconds.</p>", "text/html")

    def _reply(self, body: bytes, ctype: str):
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class NotifierHttpTests(unittest.TestCase):
    """Gerçek HTTP üzerinden yerel bir sunucuya gönderim (Telegram, ntfy, Slack, Teams)."""

    @classmethod
    def setUpClass(cls):
        cls.srv = HTTPServer(("127.0.0.1", 0), _Capture)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def test_all_channels(self):
        _Capture.received.clear()
        env = {
            "TELEGRAM_BOT_TOKEN": "123:abc", "TELEGRAM_CHAT_ID": "111,222", "TELEGRAM_API_BASE": self.base,
            "NTFY_TOPIC": "radar-test", "NTFY_URL": self.base + "/", "NTFY_TOKEN": "tk",
            "SLACK_WEBHOOK_URL": self.base + "/slack", "TEAMS_WEBHOOK_URL": self.base + "/teams",
            "NO_PROXY": "127.0.0.1,localhost", "no_proxy": "127.0.0.1,localhost",
        }
        with mock.patch.dict(os.environ, env, clear=False):
            ns = build_notifiers(Http(retries=1))
            self.assertEqual([n.name for n in ns], ["telegram", "ntfy", "slack", "teams"])
            m = Message(level="P1", title="CVE-2026-1", subtitle="Kritik açık şğüİ", url="https://x/1",
                        fields=[("Önem", "Kritik")])
            self.assertTrue(dispatch(ns, m))
        paths = [p for p, _, _ in _Capture.received]
        self.assertEqual(paths.count("/bot123:abc/sendMessage"), 2)
        tg = next(b for p, _, b in _Capture.received if p.startswith("/bot"))
        self.assertEqual(tg["parse_mode"], "HTML")
        self.assertIn("şğüİ", tg["text"])
        nt = next((h, b) for p, h, b in _Capture.received if p == "/")
        self.assertEqual((nt[1]["topic"], nt[1]["priority"]), ("radar-test", 5))
        self.assertEqual(nt[0]["Authorization"], "Bearer tk")
        self.assertIn("text", next(b for p, _, b in _Capture.received if p == "/slack"))
        teams = next(b for p, _, b in _Capture.received if p == "/teams")
        self.assertEqual(teams["attachments"][0]["contentType"], "application/vnd.microsoft.card.adaptive")

    def test_whatsapp_and_bip(self):
        _Capture.received.clear()
        env = {
            "WHATSAPP_CALLMEBOT_PHONE": "+90 555 111 22 33", "WHATSAPP_CALLMEBOT_APIKEY": "1234567",
            "WHATSAPP_CALLMEBOT_URL": self.base + "/callmebot",
            "WHATSAPP_TOKEN": "EAAG-secret-token", "WHATSAPP_PHONE_NUMBER_ID": "10987",
            "WHATSAPP_TO": "905551112233", "WHATSAPP_TEMPLATE": "zafiyet_bildirimi",
            "WHATSAPP_API_BASE": self.base,
            "BIP_USERNAME": "svc", "BIP_PASSWORD": "pw-123456", "BIP_TO": "0090 555 111 22 33",
            "BIP_API_URL": self.base + "/bip",
            "NO_PROXY": "127.0.0.1,localhost", "no_proxy": "127.0.0.1,localhost",
        }
        m = Message(level="P1", title="CVE-2026-1", subtitle="Kritik açık\nikinci satır", url="https://x/1",
                    fields=[("Etkilenen", "RHEL 9 (el9_4)")], links=[("NVD", "https://nvd/1")])
        with mock.patch.dict(os.environ, env, clear=False):
            ns = build_notifiers(Http(retries=1))
            self.assertEqual([n.name for n in ns], ["whatsapp", "whatsapp", "bip"])
            self.assertTrue(dispatch(ns, m))

        cmb = next(q for p, _, q in _Capture.received if p == "/callmebot")
        self.assertEqual((cmb["phone"], cmb["apikey"]), ("+905551112233", "1234567"))
        self.assertIn("*", cmb["text"])
        self.assertIn("https://x/1", cmb["text"])

        h, wa = next((h, b) for p, h, b in _Capture.received if p == "/v26.0/10987/messages")
        self.assertEqual(h["Authorization"], "Bearer EAAG-secret-token")
        self.assertEqual((wa["to"], wa["type"], wa["template"]["name"]), ("905551112233", "template", "zafiyet_bildirimi"))
        param = wa["template"]["components"][0]["parameters"][0]["text"]
        self.assertNotIn("\n", param)
        self.assertIn("ikinci satır", param)
        self.assertTrue(param.endswith("https://x/1"))

        h, bip = next((h, b) for p, h, b in _Capture.received if p == "/bip")
        self.assertEqual(h["Authorization"], "Basic " + base64.b64encode(b"svc:pw-123456").decode())
        self.assertEqual(bip["receiver"], {"type": 2, "address": "905551112233"})
        self.assertLessEqual(len(bip["txnid"]), 40)
        self.assertIn("el9_4", bip["composition"]["list"][0]["message"])

    def test_whatsapp_text_without_template_and_errors(self):
        env = {"WHATSAPP_TOKEN": "tok-abcdef", "WHATSAPP_PHONE_NUMBER_ID": "1", "WHATSAPP_TO": "905551112233",
               "WHATSAPP_API_BASE": self.base,
               "WHATSAPP_CALLMEBOT_PHONE": "905551112233", "WHATSAPP_CALLMEBOT_APIKEY": "badkey",
               "WHATSAPP_CALLMEBOT_URL": self.base + "/callmebot",
               "BIP_USERNAME": "svc", "BIP_PASSWORD": "pw-123456", "BIP_TO": "905551112233",
               "BIP_API_URL": self.base + "/bip-fail",
               "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"}
        with mock.patch.dict(os.environ, env, clear=False):
            ns = build_notifiers(Http(retries=1))
            _Capture.received.clear()
            with self.assertLogs("vulnradar.notifiers", level="ERROR") as logs:
                logging.disable(logging.NOTSET)
                try:
                    ok = dispatch(ns, Message(level="P2", title="T", url="https://x"))
                finally:
                    logging.disable(logging.CRITICAL)
        self.assertTrue(ok, "Cloud API başarılı; CallMeBot ve BiP hatası tüm gönderimi düşürmemeli")
        wa = next(b for p, _, b in _Capture.received if p == "/v26.0/1/messages")
        self.assertEqual(wa["type"], "text")
        joined = "\n".join(logs.output)
        self.assertIn("CallMeBot", joined)
        self.assertIn("resultcode=1008", joined)
        self.assertNotIn("badkey", joined, "apikey günlüğe sızmamalı")

    def test_min_level_filter(self):
        with mock.patch.dict(os.environ, {"SLACK_WEBHOOK_URL": self.base + "/s2", "SLACK_MIN_LEVEL": "P2",
                                          "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"}):
            ns = [n for n in build_notifiers(Http(retries=1)) if n.name == "slack"]
            _Capture.received.clear()
            self.assertTrue(dispatch(ns, Message(level="P3", title="özet"), digest=True))
            self.assertEqual(_Capture.received, [], "P3 özet Slack'e gitmemeli")


if __name__ == "__main__":
    unittest.main()
