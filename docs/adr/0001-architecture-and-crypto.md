# ADR-0001: Архитектура E2EE-галереи, OAuth Code Flow и два адаптера хранилища

* **Статус:** Принято и реализовано
* **Дата:** 2026-10-21 (актуализировано 2026-11-14)
* **Контекст:** Курсовой проект по DevOps (Тема №35: «Развертывание и управление контейнеризированным веб-приложением в облачной среде» / резервная тема №5: «Многоконтейнерная система на Docker Compose»).

## 1. Принятые архитектурные решения

1. **Клиентское шифрование (Client-Side Encryption в браузере):**
   * Фотографии и их метаданные (имена файлов, даты, контрольные суммы `SHA-256`) шифруются в браузере через стандартный `Web Crypto API` (`PBKDF2-HMAC-SHA256` + `AES-256-GCM` с `AAD = "CPV1\x01"`) до отправки в сеть.
   * Сервер приложения (`api`) и облачное хранилище никогда не получают открытые фотографии, пароль пользователя, `KEK` или `DEK`.

2. **Точная формулировка модели доверия:**
   * Система обеспечивает **клиентское шифрование данных перед отправкой в облачное хранилище при условии целостности клиентского кода (Trust-On-First-Use / честный сервер раздачи статики)**.

3. **Состав Docker Compose стека (3 контейнера):**
   * `proxy` (**Caddy 2**) — обратный прокси, терминация HTTPS, заголовки безопасности (`Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`), маршрутизация `/api/*` -> `api:3000` и `/` -> `web:8080`.
   * `web` (**Nginx Alpine**, `non-root` пользователь `nginx`) — раздает статическое клиентское приложение (`index.html`, `/src/app.js`, `/src/crypto/cpv1.js`, `/src/storage/storage-adapter.js`).
   * `api` (**Node.js 22 Alpine**, `non-root` пользователь `node`, 0 внешних зависимостей) — реализует:
     1. Проверку здоровья (`GET /api/health`) и публичную конфигурацию (`GET /api/config`).
     2. Защищенный OAuth 2.0 Code Flow и CSRF-барьер (`GET /api/auth/csrf`, `GET /api/auth/google/url`, `POST /api/auth/google/callback`, `POST /api/auth/google/refresh`).
     3. Изолированный REST API песочницы (`/api/sandbox/files` и `/api/sandbox/vault`) для локальной демонстрации и прогона CI/CD тестов без привязки к персональному Google-аккаунту. Сервер принудительно блокирует загрузку открытых изображений (`FF D8 FF`, `89 50 4E 47`, `47 49 46`) с ошибкой `400 UNENCRYPTED_MEDIA_REJECTED`.

4. **Два адаптера хранилища на фронтенде (`web/src/storage/storage-adapter.js`):**
   * `GoogleDriveAdapter` (`GoogleDriveStorageAdapter`) — напрямую из браузера обращается к `Google Drive REST API v3` (`scope: https://www.googleapis.com/auth/drive.file`) по CORS.
   * `SandboxRestAdapter` (`SandboxStorageAdapter`) — обращается к `/api/sandbox/files` и `/api/sandbox/vault`.
   * **Двойной предохранитель безопасности:** как клиентский адаптер (`assertClientSideCpv1Safety`), так и серверный эндпоинт (`inspectUploadedBuffer`) проверяют наличие сигнатуры `"CPV1\x01"` и отсутствие сигнатур открытых JPEG/PNG/GIF перед сохранением.

## 2. Пошаговый токен-поток (OAuth 2.0 Code Flow), Cookie и защита от CSRF

1. **Выдача CSRF-токена и генерация OAuth URL:**
   * Клиент запрашивает `GET /api/auth/csrf` или `GET /api/auth/google/url`.
   * Сервер генерирует криптостойкий `state` / `csrfToken`, устанавливает `HttpOnly; SameSite=Strict` куку `cpv1_csrf` и возвращает ссылку авторизации с минимальным скоупом `https://www.googleapis.com/auth/drive.file`.
2. **Обмен кода и хранение `refresh_token` (`POST /api/auth/google/callback`):**
   * Сервер проверяет CSRF-токен (`X-CSRF-Token` / `state` или пару `Origin` + `X-Requested-With: CPV1-Client`). При отсутствии или несовпадении возвращает `403 Forbidden` (`CSRF_VALIDATION_FAILED`).
   * Полученный `refresh_token` шифруется серверным ключом `SESSION_SECRET` (`AES-256-GCM`) и сохраняется в куку `cpv1_rt` с флагами `HttpOnly; Secure; SameSite=Strict; Path=/api/auth`.
   * Короткоживущий `accessToken` возвращается клиенту в JSON и хранится только в оперативной памяти вкладки.
3. **Обновление токена (`POST /api/auth/google/refresh`):**
   * Выполняется с обязательной проверкой CSRF и расшифровкой серверной куки `cpv1_rt`.
