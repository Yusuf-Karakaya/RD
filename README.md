# Zafiyet Radarı

RHEL, OpenShift, DevOps araçları ve web servisleri için yayımlanan güvenlik bulgularını yerli
ve yabancı kaynaklardan toplar, **sizin envanterinize göre süzer, önceliklendirir** ve telefonunuza
(Telegram / ntfy), e-postanıza ya da ekip kanalınıza **anında** bildirir. Önemsiz olanları günlük
özete toplar.

Sorun "bulgu bulmak" değil, **gürültü**. 7 Aralık 2026'da 24 saatlik gerçek veriyle ölçüm:

| | Kayıt |
|---|---:|
| Taranan ham kayıt (NVD 848, Red Hat 217, CISA KEV, USOM/SGB, RSS) | **1.106** |
| Anlık bildirim (aynı açık tek mesaj, aynı paketin RHSA'ları tek mesaj) | **26** (7'si kritik) |
| Günlük özete düşen (ör. yaması olmayan 141 kernel CVE'si → 2 satır) | 172 |
| Yok sayılan (envanterinizle ilgisiz) | ~840 |

Python standart kütüphanesiyle yazıldı; **hiçbir bağımlılığı yok**. GitHub Actions'ta, RHEL
sunucusunda (systemd) ya da OpenShift'te (CronJob) aynı kod çalışır.

## Kaynaklar

| Kaynak | Ne getirir |
|---|---|
| **Red Hat Security Data API** | Important/Critical CVE'ler, etkilenen ürün (RHEL 8/9/10, OpenShift 4.x) ve düzeltme durumu |
| **Red Hat Errata (RHSA)** | Yayımlanan yamalar; daha önce bildirilen CVE'ye yama çıkınca "✅ YAMA" mesajı |
| **CISA KEV** | Gerçekten istismar edilen açıklar — her eklemede bildirim |
| **T.C. Siber Güvenlik Başkanlığı (eski USOM)** | Türkçe güvenlik bildirimleri (TR-26-xxxx) |
| **NIST NVD** | Tüm yeni CVE'ler (günde ~800), izleme listenize göre süzülür |
| **GitHub Advisory Database** | npm, pip, maven, go… bağımlılık açıkları (Argo CD, Spring, Log4j …) |
| **FIRST EPSS** | Her CVE için "30 gün içinde istismar olasılığı" puanı |
| **RSS/Atom/JSON Feed** | Jenkins, GitLab, Kubernetes, Grafana duyuruları; oss-security, The Hacker News, BleepingComputer (CVE numarası çıkmadan 0-day haberi) |

## Önceliklendirme

| Seviye | Ne zaman | Nasıl gelir |
|---|---|---|
| 🚨 **KRİTİK (P1)** | İzleme listenizde **ve** CISA KEV / istismar ediliyor, Kritik, CVSS ≥ 9 veya EPSS ≥ %50 | Anında, sesli/yüksek öncelikli |
| ⚠️ **ÖNEMLİ (P2)** | İzleme listenizde ve Yüksek/Important, CVSS ≥ 7, EPSS ≥ %10, üretici duyurusu, RHSA yaması; **ya da** listenizde olmasa da CISA KEV'e eklenmiş | Anında |
| ℹ️ **BİLGİ (P3)** | İzleme listenizde ama düşük önemli; listenize uymayan Türkçe SGB bildirimleri | Her sabah 09:00 günlük özet |
| — | İzleme listenizle ilgisiz | Gönderilmez |

Gürültü azaltma kuralları:

- **Aynı açık tek mesaj**: Exchange 0-day'i CISA KEV + SGB + NVD + haber sitesinden gelirse tek mesajda 4 bağlantı olarak görürsünüz.
- **Kernel seli**: Red Hat'in "Important" dediği, yaması olmayan ve istismar sinyali taşımayan CVE'ler özete düşer; RHSA yaması çıktığında ya da KEV/EPSS sinyali geldiğinde anında bildirilir (`important_priority` ile değiştirilebilir).
- **Gruplama**: Aynı paketin farklı RHEL akışlarına çıkan RHSA'ları (ör. 12 kernel RHSA'sı) tek mesaj.
- **Yükseltme**: Özete düşmüş bir CVE sonradan KEV'e girer ya da EPSS'i fırlarsa "Neden: CISA KEV listesine eklendi" notuyla yeniden gelir.
- **Sel koruması**: Tek çalıştırmada 8'den fazla bulgu çıkarsa kalanlar tek liste mesajında gelir.
- **Kaynak sağlığı**: Bir kaynak art arda 6 çalıştırma yanıt vermezse bir kez uyarı; kesinti bitince aradaki dönem yeniden taranır.

Örnek mesajlar (7 Aralık 2026 gerçek verisi):

```
⚠️ ÖNEMLİ · CVE-2026-145693
Microsoft Exchange Server Improper Neutralization of Input During Web Page Generation (Cross-site Scripting) Vulnerability

Eşleşme: izleme listenizde değil — her CISA KEV eklemesi bildirilir
Önem: Kritik CVSS 9.3
İstismar: AKTİF OLARAK İSTİSMAR EDİLİYOR (CISA KEV) · CISA kapatma son tarihi: 2026-12-10
Etkilenen: Microsoft Exchange Server
Kaynak: CISA KEV, NVD, Siber Güvenlik Başkanlığı, The Hacker News

CISA KEV · NVD · Siber Güvenlik Başkanlığı · The Hacker News
```

```
🚨 KRİTİK · kernel güvenlik güncellemesi (12 RHSA)
Red Hat Critical errata yayımlandı: yama mevcut.

Eşleşme: RHEL
Etkilenen: Red Hat Enterprise Linux 10; Red Hat Enterprise Linux 9 (el9_4); Red Hat Enterprise Linux 8 (el8_8); …
CVE: 109 adet: CVE-2025-21737, CVE-2025-68192, …
• RHSA-2026:109343 — Red Hat Enterprise Linux 10
• RHSA-2026:109149 — Red Hat Enterprise Linux 9 (el9_4)
  …
```

## Kurulum 1: GitHub Actions (sunucu gerekmez, ~10 dakika)

1. **Telegram botu oluşturun**: Telegram'da `@BotFather` → `/newbot` → verdiği **token**'ı saklayın.
2. Kendi botunuza `/start` yazın (ekip grubu için botu gruba ekleyip bir mesaj atın).
3. **Chat ID'yi bulun**: tarayıcıda `https://api.telegram.org/bot<TOKEN>/getUpdates` adresini açın,
   `"chat":{"id": …}` değerini alın. (Ya da: `TELEGRAM_BOT_TOKEN=<TOKEN> python3 -m vulnradar telegram-chat-id`)
4. Depoda **Settings → Secrets and variables → Actions → New repository secret**:
   `TELEGRAM_BOT_TOKEN` ve `TELEGRAM_CHAT_ID`.
5. Değişiklikleri varsayılan dala (`main`) alın — zamanlanmış iş yalnızca varsayılan dalda çalışır.
6. **Actions → Zafiyet Radarı → Run workflow → `test-notify`** ile deneme mesajını alın, ardından
   `run` ile başlatın. İlk çalıştırma son 24 saati tarar ve tek bir "Radar devrede" özeti gönderir;
   sonrasında iş her 15 dakikada bir kendiliğinden çalışır.

> **Telegram yerine ntfy**: ntfy uygulamasını (Android/iOS) kurun, tahmin edilemez bir konu adına
> abone olun (ör. `radar-7f3k9q2x`) ve `NTFY_TOPIC` secret'ını ekleyin. ntfy.sh'de konu adını bilen
> herkes mesajları görebilir; hassassa kendi ntfy sunucunuzu ve `NTFY_TOKEN` kullanın.

GitHub Actions notları:
- Bu depo **herkese açık**: Actions dakikaları ücretsizdir, ancak `config.toml`'daki izleme listesi
  (teknoloji yığınınız) herkese görünür. Bu bilgi hassassa depoyu özel yapın (ücretsiz kota ayda
  2.000 dakika; 15 dakikalık aralık bunu aşar, aralığı 30–60 dakikaya çıkarın) ya da kendi sunucunuzda çalıştırın.
- Herkese açık depolarda 60 gün boyunca depo etkinliği olmazsa GitHub zamanlanmış işleri durdurur;
  Actions sekmesinden tek tıkla yeniden açılır (ya da arada bir commit yeterli).
- GitHub zamanlanmış işleri yoğunlukta birkaç dakika geciktirebilir. Dakikalar içinde haber almak
  istiyorsanız aşağıdaki sunucu/OpenShift kurulumunu kullanın (5 dakikada bir).
- Durum (hangi bulgu bildirildi) Actions önbelleğinde tutulur; repoya commit atılmaz.

## Kurulum 2: RHEL sunucusu (systemd, 5 dakikada bir)

```bash
sudo dnf install -y python3.12 git
sudo git clone https://github.com/yusuf-karakaya/rd /opt/vuln-radar
sudo install -d -m 700 /etc/vuln-radar
sudo cp /opt/vuln-radar/config.toml /etc/vuln-radar/config.toml
sudo install -m 600 /opt/vuln-radar/deploy/vuln-radar.env.example /etc/vuln-radar/env
sudo vi /etc/vuln-radar/env            # TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID … (proxy varsa HTTPS_PROXY)
sudo cp /opt/vuln-radar/deploy/systemd/vuln-radar.{service,timer} /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now vuln-radar.timer

# Deneme ve kayıtlar
cd /opt/vuln-radar && sudo bash -c 'set -a; . /etc/vuln-radar/env; python3.12 -m vulnradar test-notify'
journalctl -u vuln-radar.service -f
```

Servis `DynamicUser` ve sertleştirilmiş systemd ayarlarıyla, root yetkisi olmadan çalışır.
RHEL 9'un varsayılan Python 3.9'u ile de çalışır (`pip install tomli` gerekir).

## Kurulum 3: OpenShift (CronJob, 5 dakikada bir)

```bash
oc new-project vuln-radar
oc new-build --strategy=docker --binary --name=vuln-radar
oc patch bc/vuln-radar -p '{"spec":{"strategy":{"dockerStrategy":{"dockerfilePath":"Containerfile"}}}}'
oc start-build vuln-radar --from-dir=. --follow          # UBI 9 tabanlı imaj
oc create configmap vuln-radar-config --from-file=config.toml
# deploy/openshift/vuln-radar.yaml içindeki Secret'ı doldurun, sonra:
oc apply -f deploy/openshift/vuln-radar.yaml
oc create job --from=cronjob/vuln-radar ilk-deneme && oc logs -f job/ilk-deneme
```

## Özelleştirme (`config.toml`)

- **İzleme listesi** (`[[watch]]`): Envanterinizdeki ürünleri ekleyin/çıkarın. `patterns` büyük/küçük
  harf duyarsız düzenli ifadedir; eşleşme başlık, ürün ve paket adına bakar (açıklama metnine değil —
  açıklamada geçen "Docker", "sudo" gibi yan kelimeler yanlış alarm üretiyordu).
  `min_priority = "P1"` ile bir ürünün her bulgusunu kritik yapabilirsiniz.
- **`[filters] exclude`**: Kesinlikle istemediğiniz şeyler (varsayılan: sunucuda olmayan masaüstü paketleri).
- **`[sources.redhat] important_priority`**: `"P2"` → Red Hat "Important" CVE'lerin hepsi anında gelir.
- **`[sources.redhat_errata] important_priority`**: `"P3"` → yalnızca kritik yamalar anında, diğerleri özette.
- **`[[feeds]]`**: Yeni RSS/Atom kaynağı ekleyin. `type = "vendor"` (üretici duyurusu) ya da `"news"`.
- **`digest_time`**: Günlük özet saati (TSİ). `""` yaparsanız özet yalnızca `digest` komutuyla gider.
- **Kanal başına seviye**: `TELEGRAM_MIN_LEVEL=P2` → özet Telegram'a gelmez; `EMAIL_MIN_LEVEL=P1` → e-postaya yalnız kritikler.

## Bildirim kanalları (ortam değişkeni / GitHub secret)

| Kanal | Değişkenler |
|---|---|
| Telegram | `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` (virgülle birden fazla) |
| ntfy | `NTFY_TOPIC`, isteğe bağlı `NTFY_URL`, `NTFY_TOKEN` |
| E-posta | `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `MAIL_FROM`, `MAIL_TO` |
| Slack / Mattermost | `SLACK_WEBHOOK_URL` |
| Microsoft Teams | `TEAMS_WEBHOOK_URL` (Teams "Workflows" gelen webhook'u) |
| Discord | `DISCORD_WEBHOOK_URL` |
| WhatsApp (CallMeBot) | `WHATSAPP_CALLMEBOT_PHONE`, `WHATSAPP_CALLMEBOT_APIKEY` |
| WhatsApp (Meta Cloud API) | `WHATSAPP_TOKEN`, `WHATSAPP_PHONE_NUMBER_ID`, `WHATSAPP_TO`, `WHATSAPP_TEMPLATE` |
| BiP | `BIP_USERNAME`, `BIP_PASSWORD`, `BIP_TO` |
| Kaynak anahtarları | `NVD_API_KEY` (ücretsiz, daha hızlı), `GITHUB_TOKEN` (Actions'ta otomatik) |

Hiç kanal tanımlı değilse mesajlar ekrana yazılır. Birden fazla kanal birlikte çalışır
(ör. P1 WhatsApp'a, her şey e-postaya).

### WhatsApp

**Seçenek A — CallMeBot (kişisel, ücretsiz, 5 dakika).** Yalnızca *kendi* numaranıza mesaj atar.
1. CallMeBot'un güncel bot numarasını [kurulum sayfasından](https://www.callmebot.com/blog/free-api-whatsapp-messages/)
   alıp rehbere ekleyin.
2. O numaraya WhatsApp'tan `I allow callmebot to send me messages` yazın; size bir **apikey** döner.
3. Secret'lar: `WHATSAPP_CALLMEBOT_PHONE=+905XXXXXXXXX`, `WHATSAPP_CALLMEBOT_APIKEY=<apikey>`.
   Ekipte her kişi 1–2. adımı kendisi yapar; numaralar ve apikey'ler virgülle, aynı sırada yazılır.

Gayriresmî bir hizmettir: kapasite dolduğunda yeni kayıt almayabilir, garanti vermez. Yedek olarak
e-posta ya da ntfy kanalını da açık tutun.

**Seçenek B — Meta WhatsApp Cloud API (resmî, ekip/kurum için).**
1. [Meta for Developers](https://developers.facebook.com/) → uygulama oluştur → WhatsApp ürünü → işletme
   telefon numarası ekleyin; **Phone number ID** ve kalıcı **System User token** alın.
2. WhatsApp Manager'da *Utility* kategorisinde, Türkçe (`tr`) bir şablon oluşturup onaya gönderin, ör. adı
   `zafiyet_bildirimi`, gövdesi: `Zafiyet Radarı bildirimi: {{1}} Ayrıntılar için bağlantıya bakın.`
3. Secret'lar: `WHATSAPP_TOKEN`, `WHATSAPP_PHONE_NUMBER_ID`, `WHATSAPP_TO=905XXXXXXXXX`,
   `WHATSAPP_TEMPLATE=zafiyet_bildirimi`.

WhatsApp, kullanıcı son 24 saatte numaraya yazmadıysa yalnızca onaylı şablon kabul eder; bu yüzden
bildirim tek satırlık özet + bağlantı olarak şablonla gider. Mesaj başı ücretlendirilir:
`WHATSAPP_MIN_LEVEL=P2` (ya da `P1`) ile günlük özeti WhatsApp dışında tutun.

### BiP

Turkcell BiP'in mesaj gönderme API'si (Discover/TES `sendmsgserv`) yalnızca **Turkcell'den alınan kurumsal
BiP servis hesabıyla** çalışır; bireysel bot oluşturma yoktur. Kurumunuzun Turkcell müşteri temsilcisinden
servis hesabı (kullanıcı adı/şifre) istenir, alıcılar BiP'te servisi takip eder. Ardından:
`BIP_USERNAME`, `BIP_PASSWORD`, `BIP_TO=905XXXXXXXXX`.

## Komutlar

```bash
python3 -m vulnradar run               # tara ve bildir (özet saati geldiyse özeti de yollar)
python3 -m vulnradar run --dry-run     # hiçbir şey göndermeden ekrana yaz, durumu kaydetme
python3 -m vulnradar run --only kev,sgb  # yalnızca belirli kaynaklar
python3 -m vulnradar digest            # günlük özeti hemen gönder
python3 -m vulnradar test-notify       # tüm kanallara deneme mesajı
python3 -m vulnradar telegram-chat-id  # bota yazdıktan sonra chat id'nizi bulur
python3 -m unittest discover -s tests  # testler (çevrimdışı)
```

## Proje yapısı

```
vulnradar/
  sources/      redhat.py (CVE + RHSA) · kev.py · nvd.py · ghsa.py · sgb.py (USOM) · feeds.py
  engine.py     birleştirme, eşleştirme, KEV/EPSS zenginleştirme, öncelik, gruplama, özet
  notifiers.py  Telegram, ntfy, e-posta, Slack, Teams, Discord
  formatting.py Türkçe mesaj biçimleri
config.toml     izleme listesi ve kurallar
deploy/         systemd, OpenShift, ortam değişkeni örneği
tests/          gerçek API yanıtlarından kırpılmış örneklerle çevrimdışı testler
```
