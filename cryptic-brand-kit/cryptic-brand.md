# Cryptic · Marka ve UI / 1.0

## Logo

İsim **Cryptic**. Yatay kullanımda sembol solda, kelime işareti sağda. Açılı C dıştaki koruma sınırını, bağımsız baklava anahtar çekirdeğini anlatır. Kalkan ürün logosu değildir: yeşil, sarı ve kırmızı kalkanlar yalnızca güven durumunu gösterir.

- Sembolu küçük ikonlarda tek başına kullan; yazılı kullanımda adın tamamını göster. Favicon için küçük boyutta pikselleşmeyi gerçek tarayıcıda kontrol et.
- SVG yerel dosyadan sunulmalı. Dolgu dekorasyonu, parıltı, gradyan veya güven durumuna göre yeniden renklendirme yok.

## Tema

Varsayılan koyu **Grafit / Safir**. Safir sadece birincil eylem, bağlantı, odak ve seçili durum vurgusudur; geniş arka planları Grafit kalır. Açık tema aynı rollerin eşleniğidir. Çerçeve görsel ayırıcıdan farklıdır: form kenarı gibi anlamlı sınırlar için `control-border`, dekoratif çizgiler için `divider`.

`cryptic-theme.css` içe aktarılır. Varsayılan koyudur. Açık tema için köke `data-cryptic-theme=\"light\"`. Birincil düğme `accent` + `on-accent`; aynı ön renk hover ve active için korunur. Durum her zaman renk yanında metin veya simgeyle de gösterilir. Yeşil, sarı ve kırmızı vurgu rengi değildir.

Kontrast, tanımlı düz arka planlar üzerinde sRGB ile hesaplandı. Normal düğme metni: koyu **7.63:1**, açık **7.09:1**; hover/active dahil en düşük **6.20:1**. Üç yüzeyde anlamlı kontrol kenarı en az **3.29:1**. Bunlar renk çifti kontrolleridir, ürünün tamamı için erişilebilirlik denetimi değildir.

Tipografi: Mevcut Kryptaren UI Kit’in yerel sans ailesi; kod ve fingerprint için yerel monospace. Yeni font/CDN bağımlılığı yok.
