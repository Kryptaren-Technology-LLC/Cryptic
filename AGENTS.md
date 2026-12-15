# CRYPTIC · GLOBAL AGENT & SUBAGENT KURALLARI (AGENTS.md)

Bu dosya, Kryptaren **Cryptic** monorepo projesinde çalışan Ana Orkestratör ve tüm alt ajanlar (Subagents) için bağlayıcı teknik anayasadır.

---

## 1. MİMARİ VE MONOREPO YAPISI
* **Veritabanı:** PostgreSQL 17 (`sqlx` ile yönetilir; migration dosyaları `backend/migrations/` altındadır).
* **Backend (Rust Workspace):**
  * `backend/crates/core-auth`: Kimlik, Argon2id parola, TOTP (`RFC 6238`), oturum, tenant izolasyonlu RBAC ve Yeşil/Sarı/Kırmızı güven seviyesi karar motoru.
  * `backend/crates/api-server`: Axum REST/WebSocket API, tek seferlik kurulum sihirbazı, Auth/Admin uçları ve canlı iptal (revoke) sinyal yayıncısı.
  * `backend/crates/vpn-gateway`: Octelium benzeri Zero Trust VPN Gateway (cihaz anahtarı doğrulama, kısa ömürlü servis bağlantı izni, şifreli UDP/QUIC tüneli ve hedef servis proxy).
  * `backend/crates/cryptic-cli`: Kullanıcı girişi (`login`), cihaz kaydı (`enroll`) ve servis tüneli (`up <service>`) CLI istemcisi.
* **Frontend (`frontend/`):** Nuxt 3 + Vue 3 + TypeScript + SCSS (**Kryptaren UI Kit** tasarım tokenları ve bileşenleri).

---

## 2. KIRMIZI ÇİZGİLER VE GÜVENLİK KURALLARI
1. **Fail-Closed & Sunucu Önce:** Doğrulanamayan kimlik, süresi dolmuş/iptal edilmiş izin veya Sarı/Kırmızı güven durumunda **önce backend API ve VPN Gateway** erişimi keser. Frontend yalnızca sunucudan gelen doğrulanmış durumu gösterir; istemciden gelen yetki/renk bayrağı asla kabul edilmez.
2. **Sıfır Güven VPN Sınırı:** VPN tüneli tüm ağı açmaz; yalnızca kullanıcının rolüne ve süreli `connection-grant` kaydına bağlı **tekil hedef servise** izin verir. Admin'den yetki iptal edildiğinde (`revoke`) açık VPN tüneli anında kapatılır.
3. **Kriptografi Standardı:** **RSA kesinlikle yasaktır.** Yalnızca `Ed25519`, `X25519`, `ChaCha20-Poly1305` (veya `AES-256-GCM`), `Argon2id` ve `SHA-256` kullan.
4. **Sır Koruması:** Parola, TOTP secret, özel anahtar, kasa sırrı ve ham oturum tokenları **asla** loglara, hata mesajlarına veya `audit_logs` tablosuna yazılmaz.
5. **Atomik Kurulum:** İlk kurulum (`/api/v1/setup/complete`) veritabanında tek kazanan (single-winner) işlemiyle yalnızca bir kez çalışır; ikinci deneme `409 Conflict` ile reddedilir.

---

## 3. SUBAGENT YAZMA SINIRLARI (DOSYA ÇAKIŞMASI YASAĞI)
Her subagent yalnızca kendi atandığı dizine yazabilir. Ortak sözleşme (`docs/API-CONTRACT.md`) veya `Cargo.toml` değişikliği gerektiğinde Ana Orkestratör günceller.

| Subagent Kimliği | Sorumluluk Alanı | Tek Yazma İzni Olan Yollar |
|---|---|---|
| `rust-auth-api-agent` | Core Auth, RBAC, Kurulum, Admin API, Audit | `backend/crates/core-auth/**`, `backend/crates/api-server/**` |
| `nuxt-kryptaren-ui-agent` | Kryptaren UI Kit (SCSS), Setup, Login/TOTP, Dashboard, Admin UI | `frontend/**` |
| `rust-ztna-vpn-agent` | Zero Trust VPN Gateway, Canlı İptal ve CLI Client | `backend/crates/vpn-gateway/**`, `backend/crates/cryptic-cli/**` |
| `qa-security-test-agent` | Entegrasyon, Yetki Reddi, Replay ve VPN İptal Testleri | `backend/tests/**` |
| `lead-orchestrator` | Workspace iskeleti, Migration, API Sözleşmesi, Birleştirme | `Cargo.toml`, `docker-compose.yml`, `backend/migrations/**`, `docs/API-CONTRACT.md` |

---

## 4. TOKEN TASARRUFU VE DOĞRULAMA PROTOKOLÜ
1. **Mikro-Bağlam:** Görev dışı klasörleri okuma. Her subagent yalnızca `AGENTS.md`, `docs/API-CONTRACT.md` ve kendi yazma klasörünü inceler.
2. **Kısa Test Çıktısı:** Testleri `cargo test --workspace -- --quiet` ve frontend kontrollerini `npx nuxi typecheck` ile çalıştır; gereksiz derleme logu üretme.
3. **Teslim Özeti:** Her subagent işini bitirdiğinde Ana Orkestratör'e yalnızca **değişen dosyaları**, **çalışan komut sonucunu** ve **varsa engelleyen riski** maksimum 8 satırda bildirir.

Hafıza Kuralı: Her subagent göreve başlamadan önce .agent-state/MEMORY.md dosyasını okur. Görevi bitirdiğinde yalnızca tamamlanan uçları, değişen şema kararlarını ve açık kalan tek bir blokajı maksimum 5 madde olarak bu dosyaya işler; eski/çözülmüş maddeleri siler.