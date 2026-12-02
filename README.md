# PhotoVault — CPV1 Encrypted Cloud Photo Gallery (Тема №35 — DevOps)

Контейнеризированное веб-приложение защищенной облачной фотогалереи с **клиентским сквозным шифрованием в браузере (`CPV1`: `PBKDF2-HMAC-SHA256` + `AES-256-GCM` с `AAD`)** перед отправкой фотографий в личный **Google Диск** (или локальную песочницу **Sandbox REST API** для автотестов CI/CD).

Сервер приложения (`api`) и облачный провайдер (Google Drive) никогда не получают доступа к открытым фотографиям, оригинальным именам файлов, EXIF-метаданным, паролю пользователя или криптографическим ключам (`KEK` / `DEK`).

**Продакшн-стенд (HTTPS + HTTP/3, Let's Encrypt):** [https://myphotovault.duckdns.org](https://myphotovault.duckdns.org)

---

## Архитектура стека (Docker Compose — 3 контейнера)

```text
                       [ Браузер клиента (Web Crypto API) ]
                        |                                |
    1. HTTPS (TLS 1.3 / HTTP/3),               2. Прямая загрузка .cpv1 (CORS)
       OAuth 2.0 Code Flow, CSRF                  multipart (<=4 МБ) / resumable (>4 МБ)
                        v                                v
             +-----------------------+        +-----------------------+
             |  proxy (Caddy 2.8)    |        | Google Drive API v3   |
             |  :80/:443 (Let's Enc) |        | Папка CryptoPhotos_   |
             |  CSP, HSTS, nosniff,  |        | Vault (scope:         |
             |  Permissions-Policy   |        | drive.file)           |
             +-----------+-----------+        +-----------------------+
                         | (внутренняя изолированная сеть cpv1-net)
            +------------+------------+
            |                         |
            v                         v
  +-------------------+     +-------------------+
  | web (Nginx 1.27)  |     | api (Node.js 22)  |
  | :8080 (non-root)  |     | :3000 (non-root)  |
  | UI + EXIF + CPV1  |     | OAuth/CSRF/Sandbox|
  +-------------------+     +-------------------+
```

---

## Ключевые возможности

* **Настоящий вход через Google OAuth 2.0 (Authorization Code Flow)** и прямое хранение зашифрованных файлов `.cpv1` в папке `CryptoPhotos_Vault` на Google Диске пользователя (минимальный scope `drive.file`).
* **Нулевое знание (Zero-Knowledge):** файлы в облаке имеют обезличенные имена `cpv1_<uuid>.cpv1` и тип `application/octet-stream`; оригинальное имя, альбом, разрешение, модель камеры, дата съёмки и `SHA-256` упакованы и зашифрованы внутри контейнера `AES-256-GCM` с `AAD = "CPV1\x01"`.
* **Удобный адаптивный интерфейс (ПК + смартфон):**
  * 3-колоночная сетка и нижняя навигация на телефоне, свайпы и зум двойным тапом в полноэкранном просмотрщике, светлая и тёмная темы.
  * Загрузка отдельных фото, оригиналов из «Файлов» и **целых папок** (автоматическое разбиение на **Альбомы**).
  * Автоопределение **реальной даты съёмки** из JPEG EXIF/XMP/GPS, PNG (`eXIf`/`tIME`/`iTXt`), WebP (`EXIF`/`XMP`), HEIC/HEIF/AVIF и имён файлов смартфонов/мессенджеров (Android, Pixel, WhatsApp, Telegram, скриншоты).
  * Закреплённый многоуровневый **Таймлайн** (Годы → Месяцы → Дни).
  * **Смена пароля галереи без перешифровки фотографий** (`rewrapVaultKeyBundle`), экспорт/восстановление по **резервному ключу (`Recovery Secret`)**, чистый сброс забытого пароля и автоочистка ключей из RAM при закрытии вкладки.

---

## Быстрый старт

### 1. Запуск в Docker Compose (локально / DevOps-демонстрация)

```bash
cp .env.example .env
docker compose up -d --build --wait
docker compose ps
```

После запуска откройте в браузере:
* **Защищенная фотогалерея PhotoVault:** [http://localhost:18081](http://localhost:18081) (или [https://localhost:18443](https://localhost:18443))
* **Проверка здоровья API:** [http://localhost:18081/api/health](http://localhost:18081/api/health)

Для запуска в продакшене с доменом и автоматическим Let's Encrypt HTTPS используется `proxy/Caddyfile.prod` (через `CADDYFILE_PATH=./proxy/Caddyfile.prod` и `NODE_ENV=production` в `.env`).

Для остановки стека:
```bash
docker compose down -v
```

### 2. Локальный запуск тестов и проверки кода (Node.js 22)

Проект не использует сторонних npm-пакетов (`0 dependencies`, `0 vulnerabilities` в `npm audit`) и работает на встроенных модулях **Node.js 22**:

```bash
# 1. Проверка синтаксиса всех модулей
npm run lint

# 2. Аудит зависимостей
npm audit --audit-level=high

# 3. Запуск модульных, криптографических, EXIF и интеграционных тестов (8 наборов)
npm test
# или напрямую:
node --test tests/cpv1-and-no-jpeg.test.mjs

# 4. Запуск нагрузочного теста (120 конкурентных операций CPV1 + отчет RPS/p95/p99)
npm run test:load
# или напрямую:
node tests/load-test.mjs
```

---

## Структура репозитория

* `web/` — фронтенд-сервис (Nginx 1.27 Alpine, `non-root`, `Cache-Control: no-cache, must-revalidate`):
  * `web/index.html`, `web/favicon.svg`, `web/src/app.js` — адаптивный интерфейс PhotoVault (ПК + смартфон), загрузка фото и папок, альбомы, избранное, таймлайн, полноэкранный просмотрщик со свайпами, настройки, смена пароля, экспорт/импорт `Recovery Secret`.
  * `web/src/crypto/cpv1.js` — криптомодуль ES Modules (`PBKDF2-HMAC-SHA256`, `AES-256-GCM` с `AAD = "CPV1\x01"`, `Key Wrapping`, `rewrapVaultKeyBundle`, `packPhotoContainer` / `unpackPhotoContainer`, блокировка открытых JPEG/PNG/GIF/WebP).
  * `web/src/exif.js` — универсальный клиентский парсер даты съёмки и камеры (JPEG EXIF/XMP/GPS, PNG, WebP, HEIC/HEIF/AVIF, имена файлов смартфонов и мессенджеров).
  * `web/src/storage/storage-adapter.js` — адаптеры `GoogleDriveAdapter` (multipart + resumable upload > 4 МБ, пагинация, автоповтор при 401, `PATCH vault-meta.json`, квота Диска, полная очистка сейфа) и `SandboxRestAdapter` с клиентским предохранителем `assertClientSideCpv1Safety`.
* `api/` — легковесный бэкенд-сервис на Node.js 22 (`api/server.js`, `api/Dockerfile`, `non-root`, 0 внешних зависимостей):
  * `GET /api/health`, `GET /api/config` — статус сервиса и публичные параметры.
  * `GET /api/auth/csrf`, `GET /api/auth/google/url`, `GET|POST /api/auth/google/callback`, `POST /api/auth/google/refresh`, `POST /api/auth/logout` — реальный Google OAuth 2.0 Code Flow, зашифрованные `HttpOnly; Secure; SameSite=Strict` куки (`cpv1_rt`, `cpv1_at`), CSRF-защита и rate limiting по IP.
  * `GET|POST|DELETE /api/sandbox/files` и `/api/sandbox/vault` — песочница для локального демо и CI/CD с блокировкой открытых изображений (`400 UNENCRYPTED_MEDIA_REJECTED`); в продакшене (`NODE_ENV=production`) автоматически отключается (`403 SANDBOX_DISABLED_IN_PRODUCTION`).
* `proxy/` — `Caddyfile` (локальный/LAN режим с `tls internal`) и `Caddyfile.prod` (продакшн с автоматическим Let's Encrypt HTTPS, HTTP/3, едиными заголовками безопасности `CSP`, `HSTS`, `Permissions-Policy`, `nosniff`, `DENY`, скрытием заголовка `Server`).
* `poc/week1-gdrive-cors-poc.html` — автономный прототип 1-й недели (PoC прямой работы с Google Drive API по CORS).
* `tests/` — автотесты (`tests/cpv1-and-no-jpeg.test.mjs`, 8 наборов) и нагрузочный тест (`tests/load-test.mjs`).
* `.github/workflows/ci.yml` — конвейер CI/CD (`lint-and-test`, `docker-compose-smoke`, `deploy-cd`).
* `docs/` — документация проекта:
  * **`docs/NOTES_FOR_VLAD_CHANGES.md`** — подробные примечания для Влада обо всех выполненных доработках, продакшн-деплое и готовых тезисах для ПЗ/СРОП/презентации.
  * `docs/guide-for-vlad-screenshots.md` — пошаговое руководство по запуску и снятию всех 12 скриншотов.
  * `docs/explanatory-note.md` — пояснительная записка.
  * `docs/spec-cpv1-format.md` — спецификация формата `CPV1` и схемы `Key Wrapping`.
  * `docs/adr/0001-architecture-and-crypto.md` — архитектурное решение (ADR-0001).
  * `docs/testing-and-threat-model.md` — модель угроз, план и результаты тестирования.
  * `docs/backlog.md` — бэклог проекта и статус выполнения.
