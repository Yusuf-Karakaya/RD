"""Bildirim kanalları. Hangi kanalın açık olduğu ortam değişkenlerinden anlaşılır.

Telegram  : TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID (virgülle birden fazla)
ntfy      : NTFY_TOPIC, isteğe bağlı NTFY_URL (varsayılan https://ntfy.sh), NTFY_TOKEN
E-posta   : SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, MAIL_FROM, MAIL_TO
Slack     : SLACK_WEBHOOK_URL   (Mattermost / Rocket.Chat uyumlu)
Teams     : TEAMS_WEBHOOK_URL   (Teams "Workflows" gelen webhook'u)
Discord   : DISCORD_WEBHOOK_URL

Her kanal için <KANAL>_MIN_LEVEL (P1/P2/P3) tanımlanırsa daha düşük seviyeler o kanala gitmez;
ör. TELEGRAM_MIN_LEVEL=P2 → günlük özet Telegram'a değil yalnız e-postaya gider.
"""

from __future__ import annotations

import logging
import smtplib
import ssl
from email.message import EmailMessage

from .config import env
from .formatting import Message, to_markdown, to_telegram_html, to_text
from .http import Http, HttpError

log = logging.getLogger(__name__)

# Sistem mesajları (INFO/PATCH/WARN) P2 sayılır, özet P3.
LEVEL_RANK = {"P1": 3, "P2": 2, "PATCH": 2, "WARN": 2, "INFO": 2, "P3": 1}


class Notifier:
    name = "base"

    def __init__(self, http: Http):
        self.http = http
        self.min_rank = LEVEL_RANK.get(env(f"{self.name.upper()}_MIN_LEVEL").upper(), 0)

    def accepts(self, m: Message, digest: bool = False) -> bool:
        rank = 1 if digest else LEVEL_RANK.get(m.level, 2)
        return rank >= self.min_rank

    def send(self, m: Message, digest: bool = False) -> None:  # pragma: no cover
        raise NotImplementedError


class Telegram(Notifier):
    name = "telegram"

    def __init__(self, http, token, chat_ids):
        super().__init__(http)
        self.base = env("TELEGRAM_API_BASE", "https://api.telegram.org").rstrip("/")
        self.token, self.chat_ids = token, chat_ids

    def send(self, m, digest=False):
        for chat in self.chat_ids:
            self.http.post_json(f"{self.base}/bot{self.token}/sendMessage", {
                "chat_id": chat, "text": to_telegram_html(m), "parse_mode": "HTML",
                "link_preview_options": {"is_disabled": True},
                "disable_notification": m.level == "P3" or digest,
            })


class Ntfy(Notifier):
    name = "ntfy"
    PRIO = {"P1": 5, "P2": 4, "PATCH": 3, "WARN": 3, "INFO": 3, "P3": 2}
    TAGS = {"P1": ["rotating_light"], "P2": ["warning"], "PATCH": ["white_check_mark"],
            "WARN": ["hammer_and_wrench"], "INFO": ["satellite"], "P3": ["information_source"]}

    def __init__(self, http, url, topic, token):
        super().__init__(http)
        self.url, self.topic, self.token = url.rstrip("/"), topic, token

    def send(self, m, digest=False):
        payload = {
            "topic": self.topic, "title": f"{m.emoji} {m.title}".strip()[:250],
            "message": to_markdown(m, limit=3900).split("\n", 1)[-1].strip() or m.title,
            "priority": 2 if digest else self.PRIO.get(m.level, 3),
            "tags": self.TAGS.get(m.level, []), "markdown": True,
        }
        if m.url:
            payload["click"] = m.url
            payload["actions"] = [{"action": "view", "label": "Ayrıntı", "url": m.url}]
        headers = {"Authorization": f"Bearer {self.token}"} if self.token else {}
        self.http.post_json(self.url, payload, headers=headers)


class Email(Notifier):
    name = "email"

    def __init__(self, http, host, port, user, password, sender, recipients):
        super().__init__(http)
        self.host, self.port, self.user, self.password = host, port, user, password
        self.sender, self.recipients = sender, recipients

    def send(self, m, digest=False):
        msg = EmailMessage()
        msg["Subject"] = f"[Zafiyet Radarı] {m.headline}"[:200]
        msg["From"] = self.sender
        msg["To"] = ", ".join(self.recipients)
        if m.level == "P1":
            msg["X-Priority"] = "1"
        msg.set_content(to_text(m))
        ctx = ssl.create_default_context()
        if self.port == 465:
            with smtplib.SMTP_SSL(self.host, self.port, context=ctx, timeout=30) as s:
                self._deliver(s, msg)
        else:
            with smtplib.SMTP(self.host, self.port, timeout=30) as s:
                s.ehlo()
                if s.has_extn("starttls"):
                    s.starttls(context=ctx)
                    s.ehlo()
                self._deliver(s, msg)

    def _deliver(self, s, msg):
        if self.user:
            s.login(self.user, self.password)
        s.send_message(msg)


class Slack(Notifier):
    name = "slack"

    def __init__(self, http, url):
        super().__init__(http)
        self.url = url

    def send(self, m, digest=False):
        self.http.post_json(self.url, {"text": to_markdown(m, slack=True)})


class Discord(Notifier):
    name = "discord"

    def __init__(self, http, url):
        super().__init__(http)
        self.url = url

    def send(self, m, digest=False):
        self.http.post_json(self.url, {"content": to_markdown(m, limit=1900)})


class Teams(Notifier):
    name = "teams"

    def __init__(self, http, url):
        super().__init__(http)
        self.url = url

    def send(self, m, digest=False):
        body = [{"type": "TextBlock", "text": m.headline, "weight": "Bolder", "size": "Medium",
                 "wrap": True, "color": "Attention" if m.level == "P1" else "Default"}]
        body.append({"type": "TextBlock", "text": to_markdown(m).split("\n", 1)[-1], "wrap": True})
        card = {"type": "AdaptiveCard", "version": "1.4",
                "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "body": body}
        if m.url:
            card["actions"] = [{"type": "Action.OpenUrl", "title": "Ayrıntı", "url": m.url}]
        self.http.post_json(self.url, {"type": "message", "attachments": [
            {"contentType": "application/vnd.microsoft.card.adaptive", "content": card}]})


class Console(Notifier):
    name = "console"

    def send(self, m, digest=False):
        print("\n" + "─" * 72 + "\n" + to_text(m), flush=True)


def build_notifiers(http: Http, console: bool = False) -> list[Notifier]:
    out: list[Notifier] = []
    if env("TELEGRAM_BOT_TOKEN") and env("TELEGRAM_CHAT_ID"):
        out.append(Telegram(http, env("TELEGRAM_BOT_TOKEN"),
                            [c.strip() for c in env("TELEGRAM_CHAT_ID").split(",") if c.strip()]))
    if env("NTFY_TOPIC"):
        out.append(Ntfy(http, env("NTFY_URL", "https://ntfy.sh"), env("NTFY_TOPIC"), env("NTFY_TOKEN")))
    if env("SMTP_HOST") and env("MAIL_TO"):
        out.append(Email(http, env("SMTP_HOST"), int(env("SMTP_PORT", "587")), env("SMTP_USER"),
                         env("SMTP_PASSWORD"), env("MAIL_FROM", env("SMTP_USER") or "vuln-radar@localhost"),
                         [r.strip() for r in env("MAIL_TO").split(",") if r.strip()]))
    if env("SLACK_WEBHOOK_URL"):
        out.append(Slack(http, env("SLACK_WEBHOOK_URL")))
    if env("TEAMS_WEBHOOK_URL"):
        out.append(Teams(http, env("TEAMS_WEBHOOK_URL")))
    if env("DISCORD_WEBHOOK_URL"):
        out.append(Discord(http, env("DISCORD_WEBHOOK_URL")))
    if console or not out:
        out.append(Console(http))
    return out


def dispatch(notifiers: list[Notifier], m: Message, digest: bool = False) -> bool:
    """Mesajı tüm kanallara gönderir; en az bir kanal başarılıysa True."""
    ok, attempted = False, False
    for n in notifiers:
        if not n.accepts(m, digest):
            continue
        attempted = True
        try:
            n.send(m, digest)
            ok = True
        except (HttpError, OSError, smtplib.SMTPException) as e:
            log.error("Bildirim gönderilemedi (%s): %s", n.name, _redact(str(e)))
    return ok or not attempted


_SECRET_VARS = ("TELEGRAM_BOT_TOKEN", "NTFY_TOKEN", "SMTP_PASSWORD", "SLACK_WEBHOOK_URL",
                "TEAMS_WEBHOOK_URL", "DISCORD_WEBHOOK_URL")


def _redact(s: str) -> str:
    """Hata mesajlarındaki token/webhook adreslerini gizler (Actions günlükleri herkese açık olabilir)."""
    for name in _SECRET_VARS:
        val = env(name)
        if len(val) >= 6:
            s = s.replace(val, "***")
    return s
