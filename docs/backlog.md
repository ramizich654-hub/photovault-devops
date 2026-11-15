# Backlog проекта (P0 / P1 / P2), План Недели 1 и Статус Выполнения

## 1. План первой недели (Неделя 1: Проверка гипотез и запуск каркаса)

| Роль в команде | Задачи на Неделю 1 (8–10 часов) | Артефакт на выходе | Статус |
| :--- | :--- | :--- | :--- |
| **Участник 1 (Frontend & Crypto)** | 1. Запустить `poc/week1-gdrive-cors-poc.html` локально.<br>2. Реализовать `deriveKekFromPassword`, `wrapDek`, `unwrapDek`, `encryptCpv1`, `decryptCpv1`, `packPhotoContainer`, `unpackPhotoContainer` в `web/src/crypto/cpv1.js`.<br>3. Написать unit-тесты на проверку заголовка `CPV1\x01`, AAD, SHA-256 и провала расшифровки при подмене 1 байта. | Модуль `cpv1.js` + зеленые unit-тесты криптографии. | Выполнено |
| **Участник 2 (Интеграция & Безопасность)** | 1. Настроить OAuth 2.0 (`drive.file`) и CSRF-защиту.<br>2. Проверить через `poc/week1-gdrive-cors-poc.html` прямую загрузку `.cpv1` в Drive (CORS).<br>3. Реализовать `GoogleDriveAdapter` и `SandboxRestAdapter` + серверную проверку `inspectUploadedBuffer` в `api/server.js`. | Оба адаптера хранилища + серверная защита от открытых JPEG/PNG. | Выполнено |
| **Участник 3 (DevOps & CI/CD)** | 1. Настроить репозиторий Git и `.gitignore`.<br>2. Поднять `docker-compose.yml` (`proxy`, `web`, `api`) с healthchecks и non-root пользователями.<br>3. Настроить GitHub Actions (`.github/workflows/ci.yml`): lint, audit, unit/integration, load-тест, сборка образов, smoke-тест и CD-деплой. | Зеленый пайплайн GitHub Actions и рабочий `docker compose up --build`. | Выполнено |

---

## 2. Backlog задач (P0 / P1 / P2)

### P0 — Обязательный минимум (MVP и сдача обязательного сценария)
- [x] **[P0-1]** Модуль криптографии `CPV1` (`PBKDF2-HMAC-SHA256` + `AES-256-GCM` с `AAD = "CPV1\x01"` и контролем `SHA-256`).
- [x] **[P0-2]** Инициализация хранилища (`vault-meta.json`), генерация и обертывание `DEK` (`Key Wrapping`), экспорт и импорт секрета восстановления (`Recovery Secret`).
- [x] **[P0-3]** Два адаптера хранилища на фронтенде: `GoogleDriveAdapter` (Drive API v3 со scope `drive.file`) и `SandboxRestAdapter` (`/api/sandbox/files` и `/api/sandbox/vault`) с клиентским предохранителем безопасности.
- [x] **[P0-4]** Серверная валидация в `api`: блокировка открытых JPEG (`FF D8 FF`), PNG (`89 50 4E 47`) и GIF (`47 49 46`) с кодом `400 UNENCRYPTED_MEDIA_REJECTED`.
- [x] **[P0-5]** Полноценный веб-интерфейс фотогалереи в `web/index.html`: выбор адаптера, создание/разблокировка хранилища, загрузка фото (Drag & Drop + демо-генератор), индикация этапов шифрования, просмотр превью и метаданных, очистка памяти и восстановление в чистом браузере.
- [x] **[P0-6]** Docker Compose из 3 контейнеров (`proxy` Caddy 2, `web` Nginx Alpine non-root, `api` Node.js 22 Alpine non-root) с `healthcheck` у каждого сервиса.
- [x] **[P0-7]** CI/CD в GitHub Actions: 3 джобы (`lint-and-test`, `docker-compose-smoke`, `deploy-cd`).

### P1 — Важные улучшения по DevOps и безопасности
- [x] **[P1-1]** Шаг автоматического деплоя (`deploy-cd`) на облачный VPS по SSH при пуше в ветку `main`.
- [x] **[P1-2]** Однострочное структурированное JSON-логирование в `api/server.js` (`timestamp`, `level`, `event`, `method`, `path`, `status`, `durationMs`) без логирования секретов.
- [x] **[P1-3]** Скрипт нагрузочного тестирования `tests/load-test.mjs` с расчетом RPS, средней задержки, медианы (p50), p95 и p99.
- [x] **[P1-4]** Документирование модели угроз и результатов тестирования в `docs/testing-and-threat-model.md`.

### P2 — Дополнительные опции
- [x] **[P2-1]** Удаление зашифрованных фотографий из галереи и синхронное удаление из хранилища (`DELETE /api/sandbox/files/:id` и Google Drive `DELETE`).
- [x] **[P2-2]** Скачивание как расшифрованного оригинала, так и исходного зашифрованного контейнера `.cpv1` из модального окна инспекции.
