<div align="center">

<img src="icon-512.png" width="112" alt="Vaegis simgesi">

# Vaegis

**Uçtan uca şifreli mesajlaşma, sesli sohbet ve birlikte video izleme.**<br>
Hesap yok, kurulum yok, mesajların saklandığı bir sunucu yok. Bir oda aç, bağlantıyı gönder, konuşmaya başla.

[![Uygulamayı aç](https://img.shields.io/badge/Uygulamayı_aç-vaegischat.vercel.app-ffdf43?style=for-the-badge&labelColor=000000)](https://vaegischat.vercel.app)

[Özellikler](#özellikler) | [Nasıl çalışır?](#nasıl-çalışır) | [Güvenlik](#güvenlik) | [Proje yapısı](#proje-yapısı)

<br>

<img src="docs/bilgisayar.webp" width="820" alt="Bilgisayarda Vaegis: solda sohbetler, ortada konuşma, sağda odadakiler">

</div>

<table>
  <tr>
    <td align="center"><img src="docs/liste.webp" width="190" alt="Sohbet listesi"><br><sub>Sohbetler</sub></td>
    <td align="center"><img src="docs/sohbet.webp" width="190" alt="Sohbet ekranı"><br><sub>Sohbet</sub></td>
    <td align="center"><img src="docs/sohbet-koyu.webp" width="190" alt="Koyu temada sohbet"><br><sub>Koyu tema</sub></td>
    <td align="center"><img src="docs/arama.webp" width="190" alt="Sesli arama"><br><sub>Arama</sub></td>
    <td align="center"><img src="docs/guvenlik.webp" width="190" alt="Güvenlik kodu"><br><sub>Güvenlik kodu</sub></td>
  </tr>
</table>

## Özellikler

**Mesajlaşma**
- Yazı, fotoğraf (birden çok), dosya, konum, çizim ve sesli mesaj
- Yanıtlama, düzenleme, silme, emojiyle tepki, yıldızlama, sabitleme ve arama
- Anket, kaybolan mesajlar, zamanlanmış mesaj, sesle yazma
- `*kalın*`, `_italik_`, `~çizili~`, kod, gizli yazı ve alıntı biçimleri
- Görüldü tikleri, "yazıyor" göstergesi, bağlantı yokken sıraya alma
- Karekodla ya da bağlantıyla davet

**Sesli ve görüntülü sohbet**
- Sesli arama, kamera ve ekran paylaşımı (en fazla 8 kişi)
- 12 sesli ses değiştirici: robot, kalın, ince, canavar, uzaylı, helyum ve dahası
- Kişi başına ses düzeyi (%0 ile %200 arası) ve susturma
- El kaldırma, bas-konuş, gürültü engelleme, mikrofon ve hoparlör seçimi
- Herkesin duyduğu ses efektleri

**Birlikte izle**
- YouTube videolarını odadaki herkesle aynı anda izleme
- Videoyu bir kişi kontrol eder, diğerleri aynı saniyeye eşitlenir
- Ortak video sırası, kontrolü devretme ya da isteme, video üstünde tepkiler

**Uygulama**
- Ana ekrana eklenebilir (PWA), bildirim gönderir, internet yokken de açılır
- Açık ve koyu tema, altı vurgu rengi, on uygulama simgesi, arka plan, yazı boyutu
- Yazı tipi ve simgeler uygulamanın içinde, dışarıdan yüklenmez
- Kendine özgü ses kimliği: bütün arayüz sesleri aynı tınıdan üretildi

### KaymakBot

Sohbete `/` yazınca komutlar açılır, `/info` hepsini listeler. Mesajında `@bot` geçerse bot sana cevap verir.

| Komut | Ne yapar |
|---|---|
| `/xox` | XOX oyunu |
| `/tahmin` | Sayı tahmin oyunu, herkes katılır |
| `/tkm taş` | Taş kağıt makas |
| `/bilmece` | Bilmece, cevap 15 saniye sonra |
| `/doğruluk`, `/cesaret` | Doğruluk ya da cesaret |
| `/kura a, b, c` | Kura çeker |
| `/takım 2 ...` | Takımlara böler |
| `/hesap 12*(3+4)` | Hesap makinesi |
| `/konfeti` | Herkesin ekranında konfeti |
| `/izle bağlantı` | Birlikte izlemeyi başlatır |

## Nasıl çalışır?

```mermaid
flowchart LR
    A["Sen<br/>şifreler ve imzalar"] -- "okunamayan veri" --> S[("MQTT sunucusu<br/>hiçbir şey saklamaz")]
    S -- "okunamayan veri" --> B["Arkadaşın<br/>doğrular ve çözer"]
    A <-. "arama: doğrudan, şifreli (WebRTC)" .-> B
```

- **Mesajlar** herkese açık bir MQTT sunucusu ([HiveMQ](https://www.hivemq.com/mqtt/public-mqtt-broker/)) üzerinden gider. Sunucu sadece şifreli veri görür; oda adı, kullanıcı adları ve mesaj türü bile şifrenin içindedir.
- **Aramalar** WebRTC ile doğrudan cihazlar arasında kurulur, ses ve görüntü sunucudan geçmez.
- **Geçmiş** sadece cihazlarda tutulur. Odaya sonradan giren biri, geçmişi odadaki diğer cihazlardan imzalı olarak alır.

## Güvenlik

| Konu | Nasıl |
|---|---|
| Oda anahtarı | Rastgele 144 bitlik anahtar ya da şifreden PBKDF2-SHA256 (250.000 tur) ile türetilir |
| Davet bağlantısı | Anahtar adresin `#` kısmındadır; bu kısım ne barındırma sunucusuna ne mesaj sunucusuna gönderilir |
| Mesaj şifreleme | AES-256-GCM, oda etiketine bağlı (AAD) |
| Kimlik | Her cihazın ECDSA P-256 imza anahtarı vardır; bir kişinin anahtarı ilk görüldüğü anda hatırlanır, farklı anahtarla gelen mesaj engellenir |
| Fısıltı | ECDH P-256 ile sadece alıcının anahtarıyla şifrelenir |
| Tekrar gönderme | 10 dakikadan eski ya da daha önce görülmüş zarflar reddedilir |
| Boyut gizleme | Bütün türler tek kanaldan gider, boyutlar 256 / 4096 bayta yuvarlanır |
| Aramalar | WebRTC (DTLS-SRTP), doğrudan cihazlar arası |
| Tarayıcı | Satır içi kod çalıştırmayan sıkı CSP, başka sitelere gömülme engeli |

**Bilmen gerekenler**
- Davet bağlantısını ya da karekodu alan herkes odaya girebilir; sadece güvendiğin kişilere gönder.
- Oda anahtarı sabittir. Anahtarı ele geçiren biri, o andan sonra ulaşan mesajları okuyabilir (ileriye dönük gizlilik yoktur).
- Mesaj sunucusu içeriği göremez ama kimin ne zaman bağlandığını (IP adresi, zaman) görebilir.
- Birlikte izle açıldığında YouTube, konum paylaşıldığında OpenStreetMap bağlanan cihazın IP adresini görür.
- TURN sunucusu olmadığı için bazı sıkı kurumsal ya da mobil ağlarda aramalar bağlanmayabilir.

## Proje yapısı

```
├── index.html              Sayfa iskeleti ve simgeler
├── stil.css                Görünüm, açık ve koyu tema
├── uygulama.js             Şifreleme, sohbet, arama, birlikte izle, bot
├── ses-efekt.js            Ses değiştirici için gerçek zamanlı perde kaydırma (AudioWorklet)
├── sw.js                   Çevrimdışı çalışma ve güncelleme (service worker)
├── manifest.webmanifest    Ana ekrana ekleme bilgileri
├── icon-*.png              Uygulama simgesi (siyah beyaz)
├── simge/                  Ayarlardan seçilen renkli simgeler
├── lib/                    mqtt.js ve karekod kütüphanesi
├── yazi/                   Geist yazı tipi
├── sesler/                 Arayüz ve efekt sesleri (+ liste.json)
├── _headers                Netlify güvenlik başlıkları
├── vercel.json             Vercel güvenlik başlıkları
└── docs/                   README ekran görüntüleri
```

Derleme adımı, veritabanı ya da arka uç sunucusu yoktur.

## Kullanılanlar

- [MQTT.js](https://github.com/mqttjs/MQTT.js) ve [HiveMQ açık MQTT sunucusu](https://www.hivemq.com/mqtt/public-mqtt-broker/)
- [qrcode-generator](https://github.com/kazuhikoarase/qrcode-generator)
- [Material Symbols](https://fonts.google.com/icons) ve [Geist](https://github.com/vercel/geist-font)
- Tasarım denetimi: [unslop](https://github.com/heydamir/unslop), Damir Sokolovsky ([@heydamir](https://x.com/heydamir)), CC BY 4.0
- [YouTube IFrame API](https://developers.google.com/youtube/iframe_api_reference) ve [OpenStreetMap](https://www.openstreetmap.org/copyright)

<div align="center">
<br>
<sub>By LegendKaymak</sub>
</div>
