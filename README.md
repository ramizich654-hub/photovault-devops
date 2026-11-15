# CPV1 Encrypted Cloud Photo Gallery (Тема №35 — DevOps)

Контейнеризированное веб-приложение защищенной облачной фотогалереи с **клиентским шифрованием в браузере (`CPV1`: `PBKDF2-HMAC-SHA256` + `AES-256-GCM` с `AAD`)** перед отправкой фотографий в **Google Drive** (или локальную песочницу **Sandbox REST API**).

Сервер приложения (`api`) и облачный провайдер никогда не получают доступа к открытым фотографиям, паролю пользователя или криптографическим ключам (`KEK` / `DEK`).

---

## Архитектура стека (Docker Compose — 3 контейнера)

```text
                       [ Браузер клиента (Web Crypto API) ]
                        |                                |
   1. Статика, OAuth/CSRF, Sandbox REST        2. Прямая загрузка .cpv1 (CORS)
                        v                                v
             +-----------------------+        +-----------------------+
             |  proxy (Caddy 2)      |        | Google Drive API v3   |
             |  :18081 / HTTPS       |        | (scope: drive.file)   |
             |  CSP, HSTS, nosniff   |        +-----------------------+
             +-----------+-----------+
                         | (внутренняя сеть cpv1-net)
            +------------+------------+
            |                         |
            v                         v
  +-------------------+     +-------------------+
  | web (Nginx Alpine)|     | api (Node.js 22)  |
  | :8080 (non-root)  |     | :3000 (non-root)  |
  | UI + ES Modules   |     | OAuth/CSRF/Sandbox|
  +-------------------+     +-------------------+
```

---

## Быстрый старт

### 1. Запуск в Docker Compose (рекомендуемый способ)

```bash
cp .env.example .env
docker compose up --build -d
```

После запуска откройте в браузере:
* **Защищенная фотогалерея CPV1:** [http://localhost:18081](http://localhost:18081)
* **Проверка здоровья API:** [http://localhost:18081/api/health](http://localhost:18081/api/health)

Для остановки стека:
```bash
docker compose down -v
```

### 2. Локальный запуск тестов и проверки кода (Node.js 22)

Проект не использует сторонних npm-пакетов (`0 dependencies`, `0 vulnerabilities` в `npm audit`) и работает на встроенных модулях **Node.js 22**:

```bash
# 1. Проверка синтаксиса всех модулей
npm run lint

# 2. Запуск модульных, криптографических и интеграционных тестов (node:test)
npm test
# или напрямую:
node --test tests/cpv1-and-no-jpeg.test.mjs

# 3. Запуск нагрузочного теста (120 конкурентных операций CPV1 + отчет RPS/p95/p99)
npm run test:load
# или напрямую:
node tests/load-test.mjs
```

---

## Структура репозитория

* `web/` — фронтенд-сервис (Nginx Alpine, non-root):
  * `web/index.html`, `web/src/app.js` — интерфейс защищенной фотогалереи (переключатель `Sandbox` / `Google Drive`, создание/разблокировка хранилища, экспорт `Recovery Secret`, режим «Восстановление в чистом браузере», Drag & Drop загрузка фото с индикацией этапов `SHA-256 -> AES-256-GCM -> CPV1`, просмотр превью и метаданных).
  * `web/src/crypto/cpv1.js` — универсальный криптомодуль ES Modules (`deriveKekFromPassword`, `generateDek`, `wrapDek`, `unwrapDek`, `createVaultKeyBundle`, `unlockVaultKeyBundle`, `exportRecoverySecret`, `importRecoverySecret`, `encryptCpv1`, `decryptCpv1`, `packPhotoContainer`, `unpackPhotoContainer`).
  * `web/src/storage/storage-adapter.js` — адаптеры `GoogleDriveAdapter` (`GoogleDriveStorageAdapter`) и `SandboxRestAdapter` (`SandboxStorageAdapter`) с клиентским предохранителем безопасности (`assertClientSideCpv1Safety`).
* `api/` — легковесный бэкенд-сервис на Node.js 22 (`api/server.js`, `api/Dockerfile`):
  * `GET /api/health` — статус контейнера и время работы.
  * `GET /api/auth/csrf`, `GET /api/auth/google/url`, `POST /api/auth/google/callback`, `POST /api/auth/google/refresh` — Google OAuth 2.0 (scope `drive.file`) и защита от CSRF (`403 Forbidden` при отсутствии токена).
  * `GET / POST / DELETE /api/sandbox/files` и `/api/sandbox/vault` — песочница для автотестов и демонстрации без аккаунта Google с жесткой блокировкой открытых JPEG/PNG/GIF (`400 UNENCRYPTED_MEDIA_REJECTED`).
* `proxy/Caddyfile` — конфигурация обратного прокси Caddy 2 с заголовками безопасности (`CSP`, `HSTS`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`).
* `poc/week1-gdrive-cors-poc.html` — автономный прототип 1-й недели (PoC прямой работы с Google Drive API по CORS).
* `tests/` — автотесты (`tests/cpv1-and-no-jpeg.test.mjs`) и нагрузочный тест (`tests/load-test.mjs`).
* `.github/workflows/ci.yml` — конвейер CI/CD (`lint-and-test`, `docker-compose-smoke`, `deploy-cd`).
* `docs/` — документация проекта:
  * `docs/explanatory-note.md` — пояснительная записка.
  * `docs/spec-cpv1-format.md` — спецификация бинарного формата `CPV1` и схемы `Key Wrapping`.
  * `docs/adr/0001-architecture-and-crypto.md` — архитектурное решение (ADR-0001).
  * `docs/testing-and-threat-model.md` — модель угроз, план и результаты тестирования.
  * `docs/backlog.md` — бэклог проекта и календарный план.
