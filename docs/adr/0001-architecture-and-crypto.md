# ADR-0001: Архитектура E2EE-галереи, реальный OAuth 2.0 Code Flow и два адаптера хранилища

* **Статус:** Принято, реализовано и развёрнуто в продакшене (`https://myphotovault.duckdns.org`)
* **Дата:** 2026-10-21 (актуализировано 2026-11-22)
* **Контекст:** Курсовой проект по DevOps (Тема №35: «Развертывание и управление контейнеризированным веб-приложением в облачной среде» / резервная тема №5: «Многоконтейнерная система на Docker Compose»).

## 1. Принятые архитектурные решения

1. **Клиентское шифрование (Client-Side Encryption в браузере):**
   * Фотографии и их метаданные (оригинальное имя файла, альбом, разрешение, модель камеры, дата съёмки EXIF/XMP, контрольная сумма `SHA-256`) шифруются в браузере через стандартный `Web Crypto API` (`PBKDF2-HMAC-SHA256` + `AES-256-GCM` с `AAD = "CPV1\x01"`) до отправки в сеть.
   * На Google Диске файлы хранятся в папке `CryptoPhotos_Vault` под обезличенными именами `cpv1_<uuid>.cpv1` и с `appProperties: { format: "CPV1" }` (без открытых хешей, дат и имён).
   * Сервер приложения (`api`) и облачное хранилище никогда не получают открытые фотографии, пароль пользователя, `KEK` или `DEK`.

2. **Точная формулировка модели доверия:**
   * Система обеспечивает **клиентское шифрование данных перед отправкой в облачное хранилище при условии целостности клиентского кода (Trust-On-First-Use / честный сервер раздачи статики)**.

3. **Состав Docker Compose стека (3 контейнера):**
   * `proxy` (**Caddy 2.8 Alpine**) — обратный прокси, терминация HTTPS (в продакшене `proxy/Caddyfile.prod` — автоматический Let's Encrypt + HTTP/3; локально `proxy/Caddyfile` — `tls internal`), единые заголовки безопасности (`Content-Security-Policy`, `Strict-Transport-Security`, `Permissions-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, удаление заголовка `Server`), маршрутизация `/api/*` -> `api:3000` и `/` -> `web:8080`.
   * `web` (**Nginx 1.27 Alpine**, `non-root` пользователь `nginx`) — раздает статическое клиентское приложение (`index.html`, `favicon.svg`, `/src/app.js`, `/src/exif.js`, `/src/crypto/cpv1.js`, `/src/storage/storage-adapter.js`) с заголовком `Cache-Control: no-cache, must-revalidate`.
   * `api` (**Node.js 22 Alpine**, `non-root` пользователь `node`, 0 внешних зависимостей) — реализует:
     1. Проверку здоровья (`GET /api/health`) и публичную конфигурацию (`GET /api/config`).
     2. Реальный OAuth 2.0 Authorization Code Flow с Google (`oauth2.googleapis.com/token`), CSRF-барьер и per-IP rate limiting (`GET /api/auth/csrf`, `GET /api/auth/google/url`, `GET|POST /api/auth/google/callback`, `POST /api/auth/google/refresh`, `POST /api/auth/logout`).
     3. Изолированный REST API песочницы (`/api/sandbox/files` и `/api/sandbox/vault`) для локальной демонстрации и прогона CI/CD тестов без привязки к персональному Google-аккаунту. Сервер принудительно блокирует загрузку открытых изображений (`JPEG`, `PNG`, `GIF`, `WebP`) с ошибкой `400 UNENCRYPTED_MEDIA_REJECTED`, а в режиме `NODE_ENV=production` / `STORAGE_MODE=gdrive` полностью закрывает песочницу (`403 SANDBOX_DISABLED_IN_PRODUCTION`).

4. **Два адаптера хранилища на фронтенде (`web/src/storage/storage-adapter.js`):**
   * `GoogleDriveAdapter` (`GoogleDriveStorageAdapter`) — напрямую из браузера обращается к `Google Drive REST API v3` (`scope: https://www.googleapis.com/auth/drive.file`) по CORS. Поддерживает multipart upload (≤ 4 МБ), resumable upload (> 4 МБ), пагинацию (`nextPageToken`), обновление `vault-meta.json` на месте (`PATCH`), автоповтор при `HTTP 401`, чтение квоты Диска и полную очистку всех данных сейфа (`deleteAllVaultData`).
   * `SandboxRestAdapter` (`SandboxStorageAdapter`) — обращается к `/api/sandbox/files` и `/api/sandbox/vault`.
   * **Двойной предохранитель безопасности:** как клиентский адаптер (`assertClientSideCpv1Safety`), так и серверный эндпоинт (`inspectUploadedBuffer`) проверяют наличие сигнатуры `"CPV1\x01"` и отсутствие сигнатур открытых JPEG/PNG/GIF/WebP перед сохранением.

## 2. Пошаговый токен-поток (OAuth 2.0 Code Flow), Cookie и защита от CSRF

1. **Выдача CSRF-токена и генерация OAuth URL:**
   * Клиент запрашивает `GET /api/auth/csrf` или `GET /api/auth/google/url`.
   * Сервер генерирует криптостойкий `state` с ограниченным временем жизни (TTL), устанавливает `HttpOnly; SameSite=Lax` куку `cpv1_csrf` (требуется для безопасного возврата по редиректу от `accounts.google.com`) и возвращает URL авторизации Google с минимальными правами `openid email profile https://www.googleapis.com/auth/drive.file` и `access_type=offline`.
2. **Обмен кода и хранение токенов (`GET /api/auth/google/callback` и `POST /api/auth/google/callback`):**
   * При браузерном редиректе от Google (`GET /api/auth/google/callback`) сервер сверяет `state` с выданным хранилищем и кукой `cpv1_csrf`, при подделке перенаправляет на `/?auth_error=csrf_failed`.
   * При вызове `POST /api/auth/google/callback` сервер проверяет CSRF (`X-CSRF-Token` / `state` или `Origin` + `X-Requested-With: CPV1-Client`), при нарушении возвращает `403 Forbidden (CSRF_VALIDATION_FAILED)`.
   * Код авторизации обменивается напрямую на `https://oauth2.googleapis.com/token`. Полученные `refresh_token` и краткосрочный `access_token` шифруются серверным ключом `SESSION_SECRET` (`AES-256-GCM`) и сохраняются в куки `cpv1_rt` и `cpv1_at` с флагами `HttpOnly; Secure; SameSite=Strict; Path=/api/auth`.
3. **Восстановление и обновление токена (`POST /api/auth/google/refresh`) и выход (`POST /api/auth/logout`):**
   * Выполняются с обязательной проверкой CSRF. При истечении `access_token` сервер автоматически обновляет его через `oauth2.googleapis.com/token` по расшифрованной куке `cpv1_rt`, а в браузере `access_token` живёт только в оперативной памяти вкладки.
   * Выход (`POST /api/auth/logout`) немедленно обнуляет куки `cpv1_rt`, `cpv1_at`, `cpv1_csrf`, а фронтенд очищает `DEK` и все `ObjectURL` из RAM.
