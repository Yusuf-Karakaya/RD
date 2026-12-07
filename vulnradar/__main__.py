"""Komut satırı.

  python -m vulnradar run            # kaynakları tara, yeni bulguları bildir
  python -m vulnradar run --dry-run  # hiçbir şey göndermeden ekrana yaz, durumu kaydetme
  python -m vulnradar digest         # günlük özeti hemen gönder (normalde `run` saati gelince yollar)
  python -m vulnradar test-notify    # yapılandırılan tüm kanallara deneme mesajı
  python -m vulnradar telegram-chat-id   # bota yazdıktan sonra chat id'nizi bulur
"""

from __future__ import annotations

import argparse
import logging
import sys

from . import __version__
from .config import env, load_config
from .engine import Engine
from .formatting import Message
from .http import Http, HttpError
from .notifiers import Console, build_notifiers, dispatch
from .state import load_state, save_state


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="vulnradar", description="Zafiyet Radarı " + __version__)
    ap.add_argument("command", choices=["run", "digest", "test-notify", "telegram-chat-id"])
    ap.add_argument("-c", "--config", help="TOML yapılandırma dosyası (varsayılan: config.toml)")
    ap.add_argument("--state", help="durum dosyası (varsayılan: yapılandırmadaki state_file)")
    ap.add_argument("--dry-run", action="store_true", help="gönderme, yalnızca ekrana yaz; durumu kaydetme")
    ap.add_argument("--lookback-hours", type=float, help="ilk çalıştırmada geriye bakış süresi")
    ap.add_argument("--only", help="yalnızca bu kaynaklar (virgülle): kev,redhat,redhat_errata,sgb,nvd,ghsa,feeds")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)-7s %(message)s", datefmt="%H:%M:%S")
    config = load_config(args.config)
    http = Http()
    notifiers = [Console(http)] if args.dry_run else build_notifiers(http)
    state_path = args.state or config.state_file

    if args.command == "telegram-chat-id":
        return _telegram_chat_id(http)

    if args.command == "test-notify":
        names = ", ".join(n.name for n in notifiers)
        ok = dispatch(notifiers, Message(
            level="INFO", title="Deneme mesajı",
            subtitle=f"Zafiyet Radarı bu kanala ulaşabiliyor. Etkin kanallar: {names}.",
            fields=[("Seviyeler", "🚨 KRİTİK (P1) · ⚠️ ÖNEMLİ (P2) · ℹ️ günlük özet (P3)")]))
        print("Gönderildi." if ok else "Gönderilemedi; ayrıntılar yukarıda.")
        return 0 if ok else 1

    state = load_state(state_path)
    engine = Engine(config, state, http, notifiers, lookback_hours=args.lookback_hours)

    if args.command == "digest":
        ok = engine.digest()
        if not args.dry_run:
            save_state(state_path, state)
        return 0 if ok else 1

    only = {s.strip() for s in args.only.split(",")} if args.only else None
    result = engine.run(only=only)
    logging.info("Taranan: %d · birleşik: %d · anlık: %d · özet: %d · gönderilen: %d · hatalı kaynak: %d",
                 result.scanned, len(result.findings), len(result.instant), len(result.digest),
                 result.sent, len(result.errors))
    if engine.digest_due():
        logging.info("Günlük özet zamanı geldi; gönderiliyor.")
        engine.digest()
    if not args.dry_run:
        save_state(state_path, state)
    if result.errors and result.scanned == 0:
        return 2  # hiçbir kaynağa ulaşılamadı (ağ/proxy sorunu)
    return 0


def _telegram_chat_id(http: Http) -> int:
    token = env("TELEGRAM_BOT_TOKEN")
    if not token:
        print("Önce TELEGRAM_BOT_TOKEN ortam değişkenini tanımlayın.")
        return 1
    base = env("TELEGRAM_API_BASE", "https://api.telegram.org").rstrip("/")
    try:
        data = http.get_json(f"{base}/bot{token}/getUpdates")
    except HttpError as e:
        print("Telegram'a ulaşılamadı:", str(e).replace(token, "***"))
        return 1
    chats = {}
    for u in data.get("result", []):
        msg = u.get("message") or u.get("channel_post") or u.get("my_chat_member") or {}
        chat = msg.get("chat") or {}
        if chat.get("id"):
            chats[chat["id"]] = chat.get("title") or chat.get("username") or chat.get("first_name") or ""
    if not chats:
        print("Henüz mesaj yok. Telegram'da botunuza /start yazın (grup için bota gruba ekleyip bir mesaj atın) ve tekrar çalıştırın.")
        return 1
    for cid, name in chats.items():
        print(f"TELEGRAM_CHAT_ID={cid}    # {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
