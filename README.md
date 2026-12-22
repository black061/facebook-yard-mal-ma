# NEXORA

NEXORA is a deployable community MVP: account registration/login, chat rooms, realtime room messages, link sharing, daily per-account and per-IP quotas, moderation roles, user bans, member message/link history and audit logs.

## Important scope
This is a functional foundation, not a finished production platform. Before public launch, complete the hardening checklist below, add automated tests, configure backups, and review privacy/legal requirements. The initial account registered becomes `owner`; protect the first registration and promote trusted accounts only.

## Run locally
1. Install Node.js 20+ and PostgreSQL.
2. Create a PostgreSQL database and run `psql "$DATABASE_URL" -f schema.sql` (the server also applies the schema at startup).
3. Copy `.env.example` to `.env`, set `DATABASE_URL` and a long random `SESSION_SECRET`.
4. Run `npm install`, then `npm start`.
5. Open `http://localhost:3000`.
6. For registration verification and password recovery, configure the Gmail SMTP variables listed below.

## Deploy to Render
1. Push this folder to a GitHub repository.
2. Create a Render PostgreSQL database.
3. Create a Render Web Service from the repository. Render can use `render.yaml`.
4. Set `DATABASE_URL` to the Render database internal connection string. Set `SESSION_SECRET` to a long random value. Keep `TRUST_PROXY=1`.
5. Add the email variables below in Render Environment, deploy, then open the service URL. The first registered account is the owner.

## Gmail e-posta doğrulama ve şifre kurtarma
Yeni kayıtlar e-posta doğrulaması ister. Giriş ekranında “Şifremi unuttum” bağlantısı bulunur; sıfırlama bağlantısı 30 dakika, doğrulama bağlantısı 24 saat geçerlidir. Mevcut eski hesaplar geriye dönük olarak kilitlenmez.

Render → Environment bölümüne şu değişkenleri ekle:
- `APP_URL`: Render sitenin tam adresi, ör. `https://nexora.onrender.com` (sonunda `/` olmasın).
- `SMTP_HOST`: `smtp.gmail.com`
- `SMTP_PORT`: `587`
- `SMTP_SECURE`: `false`
- `SMTP_USER`: NEXORA e-postaları için kullanacağın Gmail adresi.
- `SMTP_PASS`: Gmail normal şifresi değil, Google hesabında 2 Adımlı Doğrulama açıldıktan sonra oluşturulan 16 karakterli Uygulama Şifresi.
- `MAIL_FROM`: `NEXORA <seninadresin@gmail.com>`

Gmail Uygulama Şifresi oluşturma: Google Hesabı → Güvenlik → 2 Adımlı Doğrulama'yı aç → Uygulama şifreleri → yeni bir uygulama şifresi oluştur. Bu şifreyi yalnızca Render Environment alanına gir; GitHub'a, koda veya sohbete yazma. SMTP bilgileri olmadan yeni kayıt ve şifre sıfırlama e-postaları gönderilemez.

## Roles
- owner: highest privileges; only owner can grant roles equal to or above their own.
- admin: manage member roles/quotas/bans and inspect message history.
- moderator: manage member quotas/roles below their own and bans; message deletion.
- vip/member: community access.

## Quotas
Daily limits are independent: each member has `link_limit`, and each source IP has `ip_link_limit`. A member's own account limit and the IP-wide limit must both have remaining capacity. Limits default to 1. Quotas reset at 00:00 UTC in this MVP; change `dayStart()` in `server.js` if you require Europe/Istanbul midnight. IP addresses are HMAC-SHA256 hashed with the session secret rather than stored raw.

## Privacy and safety
- Tell members clearly that chat history is retained and can be reviewed by authorized staff.
- Publish retention periods and deletion/appeal rules. Do not promise indefinite retention.
- Restrict access to message history to trusted staff; history access auditing should be added before production.
- The current MVP logs moderation changes, but does not yet audit every history view.
- IP quotas can affect people sharing a household, school, workplace, carrier NAT or public Wi-Fi. Provide a staff-managed exception/appeal process.
- Configure TLS, database backups, monitoring, email verification, password reset, CSRF protection, stronger abuse prevention and a tested restore process before public launch.
- Use a proper trusted-proxy configuration. Never accept arbitrary client-supplied IP headers.
- The chat currently stores messages and broadcasts them to the room; add message throttling, spam controls and moderation workflow before public launch.

## Current MVP limitations
- Gmail SMTP environment variables must be configured before email verification and password reset can send messages.
- Room creation is currently available to authenticated users; implement configurable room permissions if desired.
- Role editing UI is intentionally basic; server enforces hierarchy.
- Message history API is admin-only; moderator can manage quotas/ban but cannot inspect history.
- Ban duration field is supported by API (`banHours`) but UI currently exposes permanent ban toggle only.
- Link posting checks account/IP limits; deleting a link does not restore quota.


## Arayüz güncellemesi
- Ana site menüleri koyu ve daha düşük kontrastlı bir gezinme çubuğunda toplandı.
- Paket/ücretli üyelik sistemi şimdilik kaldırıldı. Link paylaşım kotaları yönetim panelinden üye ve IP bazında düzenlenebilir.
- Yönetim paneli ana siteden ayrıldı: giriş yapmış yetkililer `/yonetim` adresinden erişir.
- Yönetim paneli ayrı `/yonetim` adresinde açılır; yetki kontrolü sunucu tarafında yapılır.
- Paket mağazası, paket siparişleri ve ödeme akışları bu sürümde bulunmaz.


## Render Blueprint ile yayınlama (NEXORA)

Bu depoda `render.yaml` hem Node.js web servisini hem PostgreSQL veritabanını tanımlar.
GitHub deposunun ana dizininde `render.yaml`, `package.json`, `server.js`, `schema.sql` ve `public/` klasörü bulunmalıdır; bunları başka bir alt klasörün içinde bırakmayın.

1. GitHub'a bu ZIP'in içindeki dosyaları/klasörleri depo ana dizinine yükleyin.
2. Render Dashboard → **New** → **Blueprint** seçin ve bu GitHub deposunu bağlayın.
3. Render'ın oluşturacağı `nexora-community` web servisi ve `nexora-db` veritabanını inceleyin. Deploy öncesinde Render ekranda planların ücretini gösterir; onaylamadan ücretli kaynak oluşturulmaz.
4. Blueprint'i deploy edin. Web servisi hazır olduğunda `onrender.com` adresini açın.
5. Web servisi → **Environment** bölümünde Gmail değişkenlerini ekleyin: `APP_URL`, `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURE`, `SMTP_USER`, `SMTP_PASS`, `MAIL_FROM`. `APP_URL` Render'ın verdiği tam HTTPS adresi olmalı.
6. Gmail'de 2 adımlı doğrulamayı açıp 16 karakterli Uygulama Şifresi oluşturun. Normal Gmail şifrenizi kullanmayın. Değişkenleri kaydedip servisi yeniden deploy edin.

Not: Bu yapılandırma ücretli web ve veritabanı planı kullanır; kalıcı kullanım ve SMTP ile e-posta göndermek için seçilmiştir. Render'ın ücretsiz web servisleri SMTP portu 587 üzerinden e-posta gönderemez; ücretsiz PostgreSQL de 30 gün sonra sona erer. Render'da ücret onayı vermeden önce plan tutarlarını kontrol edin.
