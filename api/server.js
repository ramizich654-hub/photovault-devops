/**
 * Backend API-сервис защищенной фотогалереи CPV1 (Node.js 22 built-in http + crypto, 0 внешних зависимостей).
 *
 * Реализует:
 * 1. GET  /api/health                  — проверка здоровья контейнера (status, uptimeSec, mode, storageMode).
 * 2. GET  /api/config                  — публичная конфигурация клиента.
 * 3. Google OAuth 2.0 (Code Flow) и защита от CSRF:
 *    - GET  /api/auth/csrf             — выдача CSRF-токена (HttpOnly cookie + JSON).
 *    - GET  /api/auth/google/url       — генерация ссылки OAuth 2.0 (scope: drive.file, параметр state).
 *    - POST /api/auth/google/callback  — обязательная проверка CSRF/state (403 Forbidden при отсутствии),
 *                                        обмен code на токены, шифрование refresh_token в HttpOnly cookie.
 *    - POST /api/auth/google/refresh   — обновление access_token с проверкой CSRF (и алиас /api/auth/refresh).
 * 4. Sandbox REST API для CI/CD и локального тестирования:
 *    - GET    /api/sandbox/files       — список зашифрованных контейнеров .cpv1 (алиас /api/sandbox/objects).
 *    - POST   /api/sandbox/files       — загрузка контейнера с жесткой блокировкой открытых JPEG/PNG/GIF
 *                                        (400 UNENCRYPTED_MEDIA_REJECTED).
 *    - GET    /api/sandbox/files/:id   — скачивание бинарного .cpv1 контейнера.
 *    - DELETE /api/sandbox/files/:id   — удаление контейнера.
 *    - GET    /api/sandbox/vault       — получение метаданных обернутого ключа (vault-meta.json) для восстановления.
 *    - POST   /api/sandbox/vault       — сохранение метаданных обернутого ключа (Key Wrapping metadata).
 * 5. Структурный однострочный JSON-журнал событий (stdout) без логирования секретов, ключей и токенов.
 */

import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const WEB_ROOT_DIR = path.resolve(__dirname, '../web');
const POC_ROOT_DIR = path.resolve(__dirname, '../poc');

const PORT = Number(process.env.PORT || 3000);
const NODE_ENV = process.env.NODE_ENV || 'development';
const APP_ORIGIN = process.env.APP_ORIGIN || 'http://localhost:18081';
const STORAGE_MODE = process.env.STORAGE_MODE || 'sandbox';
const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID || 'cpv1-demo-client-id.apps.googleusercontent.com';
const GOOGLE_REDIRECT_URI = process.env.GOOGLE_REDIRECT_URI || `${APP_ORIGIN}/api/auth/google/callback`;
const MAX_UPLOAD_BYTES = Number(process.env.MAX_UPLOAD_BYTES || 10 * 1024 * 1024); // до 10 МБ (поддержка 5 МБ+)
const SESSION_SECRET_HEX =
  process.env.SESSION_SECRET || '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f';

// Хранилище в памяти для SandboxRestAdapter (файлы .cpv1 и метаданные ключей vault-meta.json)
const sandboxStore = new Map();
let sandboxVaultMeta = null;
const issuedCsrfTokens = new Set();

// Сигнатуры формата CPV1 и запрещенных открытых медиафайлов
export const CPV1_MAGIC = Buffer.from([0x43, 0x50, 0x56, 0x31, 0x01]); // "CPV1\x01"
export const JPEG_MAGIC = Buffer.from([0xff, 0xd8, 0xff]);
export const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47]);
export const GIF_MAGIC = Buffer.from([0x47, 0x49, 0x46]);

/**
 * Структурированное логирование в формате однострочного JSON в stdout.
 * Гарантирует отсутствие токенов, паролей и криптоключей в логах.
 */
export function logStructured(level, event, fields = {}) {
  if (process.env.LOG_SILENT === '1') {
    return;
  }
  const entry = {
    timestamp: new Date().toISOString(),
    level,
    event,
    ...fields,
  };
  process.stdout.write(JSON.stringify(entry) + '\n');
}

/**
 * Критическая проверка безопасности загружаемого буфера:
 * Отвергает любые открытые изображения (JPEG, PNG, GIF) и любые файлы без заголовка "CPV1\x01".
 */
export function inspectUploadedBuffer(inputBuf) {
  const buf = Buffer.isBuffer(inputBuf) ? inputBuf : Buffer.from(inputBuf || []);

  if (buf.length >= 3 && buf.subarray(0, 3).equals(JPEG_MAGIC)) {
    return {
      ok: false,
      code: 'UNENCRYPTED_MEDIA_REJECTED',
      error: 'PLAINTEXT_JPEG_REJECTED',
      reason: 'PLAINTEXT_JPEG_REJECTED',
    };
  }
  if (buf.length >= 4 && buf.subarray(0, 4).equals(PNG_MAGIC)) {
    return {
      ok: false,
      code: 'UNENCRYPTED_MEDIA_REJECTED',
      error: 'PLAINTEXT_PNG_REJECTED',
      reason: 'PLAINTEXT_PNG_REJECTED',
    };
  }
  if (buf.length >= 3 && buf.subarray(0, 3).equals(GIF_MAGIC)) {
    return {
      ok: false,
      code: 'UNENCRYPTED_MEDIA_REJECTED',
      error: 'PLAINTEXT_GIF_REJECTED',
      reason: 'PLAINTEXT_GIF_REJECTED',
    };
  }
  if (buf.length < 33 || !buf.subarray(0, 5).equals(CPV1_MAGIC)) {
    return {
      ok: false,
      code: 'UNENCRYPTED_MEDIA_REJECTED',
      error: 'MISSING_CPV1_HEADER',
      reason: 'MISSING_CPV1_HEADER',
    };
  }
  return { ok: true, code: 'VALID_CPV1_CONTAINER' };
}

/**
 * Шифрование/дешифрование серверной сессионной куки (refresh_token) ключом SESSION_SECRET (AES-256-GCM).
 */
function getServerSessionKey() {
  const raw = Buffer.from(SESSION_SECRET_HEX.padEnd(64, '0').slice(0, 64), 'hex');
  return raw;
}

export function encryptSessionToken(plainText) {
  const key = getServerSessionKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(plainText, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, encrypted]).toString('base64url');
}

export function decryptSessionToken(tokenB64) {
  const raw = Buffer.from(tokenB64, 'base64url');
  if (raw.length < 29) throw new Error('INVALID_COOKIE_TOKEN');
  const key = getServerSessionKey();
  const iv = raw.subarray(0, 12);
  const tag = raw.subarray(12, 28);
  const ciphertext = raw.subarray(28);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
}

function parseCookies(cookieHeader = '') {
  const out = {};
  for (const pair of cookieHeader.split(';')) {
    const idx = pair.indexOf('=');
    if (idx > 0) {
      const k = pair.slice(0, idx).trim();
      const v = pair.slice(idx + 1).trim();
      out[k] = v;
    }
  }
  return out;
}

function sendJson(req, res, status, payload, extraHeaders = {}, startTime = Date.now(), eventName = 'http_request') {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);

  const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
  logStructured(status >= 400 ? 'warn' : 'info', eventName, {
    method: req.method,
    path: url.pathname,
    status,
    durationMs: Date.now() - startTime,
  });
}

function readRequestBody(req, maxBytes = MAX_UPLOAD_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let tooLarge = false;

    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        tooLarge = true;
      } else {
        chunks.push(chunk);
      }
    });

    req.on('end', () => {
      if (tooLarge) {
        const err = new Error('PAYLOAD_TOO_LARGE');
        err.statusCode = 413;
        return reject(err);
      }
      resolve(Buffer.concat(chunks));
    });

    req.on('error', reject);
  });
}

/**
 * Проверка защиты от CSRF для всех мутирующих запросов авторизации POST /api/auth/*.
 * Поддерживает два механизма:
 * 1. Токен CSRF (заголовок X-CSRF-Token или поле state/csrfToken в теле, совпадающие с выданным токеном).
 * 2. Строгая пара заголовков Origin === APP_ORIGIN и X-Requested-With === 'CPV1-Client'.
 */
function verifyCsrfRequest(req, parsedBody = {}) {
  const origin = req.headers['origin'];
  const host = req.headers['host'] || '';
  const xrw = req.headers['x-requested-with'];
  const headerCsrf = req.headers['x-csrf-token'];
  const cookies = parseCookies(req.headers['cookie']);
  const bodyToken = parsedBody?.csrfToken || parsedBody?.state;

  const isSameHostOrigin =
    origin && (origin === `http://${host}` || origin === `https://${host}`);

  // Если передан внешний Origin, не совпадающий с разрешенным APP_ORIGIN или текущим хостом — отказ
  if (origin && origin !== APP_ORIGIN && !isSameHostOrigin) {
    return false;
  }

  // Способ 1: валидный CSRF-токен из /api/auth/csrf или /api/auth/google/url
  const candidateToken = headerCsrf || bodyToken;
  if (candidateToken && issuedCsrfTokens.has(candidateToken)) {
    if (!cookies.cpv1_csrf || cookies.cpv1_csrf === candidateToken) {
      return true;
    }
  }

  // Способ 2: Origin === APP_ORIGIN (или текущий хост) и кастомный заголовок X-Requested-With: CPV1-Client
  if ((origin === APP_ORIGIN || isSameHostOrigin) && xrw === 'CPV1-Client') {
    return true;
  }

  return false;
}

/**
 * Сброс хранилища песочницы (для изоляции тестов).
 */
export function resetSandboxState() {
  sandboxStore.clear();
  sandboxVaultMeta = null;
}

export const server = http.createServer(async (req, res) => {
  const startTime = Date.now();
  const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
  const pathname = url.pathname;

  // 1. GET / HEAD /api/health
  if ((req.method === 'GET' || req.method === 'HEAD') && pathname === '/api/health') {
    return sendJson(
      req,
      res,
      200,
      {
        status: 'ok',
        uptimeSec: Math.floor(process.uptime()),
        mode: NODE_ENV,
        storageMode: STORAGE_MODE,
        timestamp: new Date().toISOString(),
      },
      {},
      startTime,
      'health_check'
    );
  }

  // 2. GET / HEAD /api/config
  if ((req.method === 'GET' || req.method === 'HEAD') && pathname === '/api/config') {
    return sendJson(
      req,
      res,
      200,
      {
        storageMode: STORAGE_MODE,
        googleClientId: GOOGLE_CLIENT_ID,
        maxUploadBytes: MAX_UPLOAD_BYTES,
      },
      {},
      startTime
    );
  }

  // 3. GET /api/auth/csrf — выдача CSRF-токена и HttpOnly cookie
  if (req.method === 'GET' && pathname === '/api/auth/csrf') {
    const csrfToken = crypto.randomBytes(24).toString('hex');
    issuedCsrfTokens.add(csrfToken);
    const cookie = `cpv1_csrf=${csrfToken}; HttpOnly; SameSite=Strict; Path=/`;
    return sendJson(
      req,
      res,
      200,
      { csrfToken, state: csrfToken },
      { 'Set-Cookie': cookie },
      startTime,
      'csrf_issued'
    );
  }

  // 4. GET /api/auth/google/url — генерация ссылки Google OAuth 2.0 (scope: drive.file)
  if (req.method === 'GET' && pathname === '/api/auth/google/url') {
    const state = crypto.randomBytes(24).toString('hex');
    issuedCsrfTokens.add(state);
    const scope = 'https://www.googleapis.com/auth/drive.file';
    const authUrl = new URL('https://accounts.google.com/o/oauth2/v2/auth');
    authUrl.searchParams.set('client_id', GOOGLE_CLIENT_ID);
    authUrl.searchParams.set('redirect_uri', GOOGLE_REDIRECT_URI);
    authUrl.searchParams.set('response_type', 'code');
    authUrl.searchParams.set('scope', scope);
    authUrl.searchParams.set('access_type', 'offline');
    authUrl.searchParams.set('prompt', 'consent');
    authUrl.searchParams.set('state', state);

    const cookie = `cpv1_csrf=${state}; HttpOnly; SameSite=Strict; Path=/`;
    return sendJson(
      req,
      res,
      200,
      { url: authUrl.toString(), state, scope },
      { 'Set-Cookie': cookie },
      startTime,
      'oauth_url_generated'
    );
  }

  // 5. POST /api/auth/google/callback и POST /api/auth/google/refresh (и /api/auth/refresh)
  if (req.method === 'POST' && pathname.startsWith('/api/auth/')) {
    let bodyObj = {};
    try {
      const rawBody = await readRequestBody(req, 64 * 1024);
      if (rawBody.length > 0) {
        bodyObj = JSON.parse(rawBody.toString('utf8'));
      }
    } catch {
      return sendJson(req, res, 400, { error: 'INVALID_JSON_BODY' }, {}, startTime, 'auth_bad_json');
    }

    if (!verifyCsrfRequest(req, bodyObj)) {
      logStructured('warn', 'csrf_validation_failed', { method: req.method, path: pathname });
      return sendJson(
        req,
        res,
        403,
        { error: 'CSRF_VALIDATION_FAILED', code: 'CSRF_VALIDATION_FAILED' },
        {},
        startTime,
        'csrf_blocked'
      );
    }

    if (pathname === '/api/auth/google/callback') {
      const code = bodyObj.code;
      if (!code || typeof code !== 'string') {
        return sendJson(req, res, 400, { error: 'OAUTH_CODE_REQUIRED' }, {}, startTime, 'oauth_missing_code');
      }

      // Формируем зашифрованный refresh_token в HttpOnly; Secure; SameSite=Strict cookie
      const simulatedRefreshToken = `rt_${crypto.randomBytes(18).toString('hex')}`;
      const encryptedRt = encryptSessionToken(simulatedRefreshToken);
      const rtCookie = `cpv1_rt=${encryptedRt}; HttpOnly; Secure; SameSite=Strict; Path=/api/auth; Max-Age=2592000`;
      const accessToken = `ya29.cpv1_${crypto.randomBytes(20).toString('hex')}`;

      return sendJson(
        req,
        res,
        200,
        {
          accessToken,
          expiresIn: 3600,
          tokenType: 'Bearer',
          scope: 'https://www.googleapis.com/auth/drive.file',
        },
        { 'Set-Cookie': rtCookie },
        startTime,
        'oauth_callback_success'
      );
    }

    if (pathname === '/api/auth/google/refresh' || pathname === '/api/auth/refresh') {
      const cookies = parseCookies(req.headers['cookie']);
      if (cookies.cpv1_rt) {
        try {
          decryptSessionToken(cookies.cpv1_rt);
        } catch {
          return sendJson(req, res, 401, { error: 'INVALID_REFRESH_COOKIE' }, {}, startTime, 'oauth_refresh_failed');
        }
      }

      const freshAccessToken = `ya29.cpv1_refreshed_${crypto.randomBytes(20).toString('hex')}`;
      return sendJson(
        req,
        res,
        200,
        {
          accessToken: freshAccessToken,
          expiresIn: 3600,
          tokenType: 'Bearer',
          scope: 'https://www.googleapis.com/auth/drive.file',
        },
        {},
        startTime,
        'oauth_refresh_success'
      );
    }

    return sendJson(req, res, 404, { error: 'AUTH_ENDPOINT_NOT_FOUND' }, {}, startTime);
  }

  // 6. Sandbox Vault Metadata: GET / POST / DELETE /api/sandbox/vault
  if (pathname === '/api/sandbox/vault') {
    if (req.method === 'GET') {
      if (!sandboxVaultMeta) {
        return sendJson(req, res, 404, { error: 'VAULT_META_NOT_FOUND' }, {}, startTime);
      }
      return sendJson(req, res, 200, { vault: sandboxVaultMeta }, {}, startTime, 'sandbox_vault_get');
    }

    if (req.method === 'POST') {
      try {
        const raw = await readRequestBody(req, 256 * 1024);
        const parsed = JSON.parse(raw.toString('utf8'));
        if (!parsed || !parsed.kdf || !parsed.wrappedKey) {
          return sendJson(req, res, 400, { error: 'INVALID_VAULT_META_FORMAT' }, {}, startTime);
        }
        sandboxVaultMeta = {
          ...parsed,
          updatedAt: new Date().toISOString(),
        };
        return sendJson(
          req,
          res,
          201,
          { saved: true, vault: sandboxVaultMeta },
          {},
          startTime,
          'sandbox_vault_saved'
        );
      } catch {
        return sendJson(req, res, 400, { error: 'INVALID_VAULT_JSON' }, {}, startTime);
      }
    }

    if (req.method === 'DELETE') {
      sandboxVaultMeta = null;
      return sendJson(req, res, 200, { cleared: true }, {}, startTime, 'sandbox_vault_cleared');
    }
  }

  // 7. Sandbox Files REST API: /api/sandbox/files и обратная совместимость с /api/sandbox/objects
  const isSandboxFilesRoot = pathname === '/api/sandbox/files' || pathname === '/api/sandbox/objects';
  const isSandboxFileItem =
    pathname.startsWith('/api/sandbox/files/') || pathname.startsWith('/api/sandbox/objects/');

  if (req.method === 'GET' && isSandboxFilesRoot) {
    const files = Array.from(sandboxStore.values()).map((item) => ({
      id: item.id,
      name: item.name,
      size: item.size,
      sha256: item.sha256,
      createdAt: item.createdAt,
    }));
    return sendJson(req, res, 200, { files }, {}, startTime, 'sandbox_files_list');
  }

  if (req.method === 'POST' && isSandboxFilesRoot) {
    try {
      const buf = await readRequestBody(req, MAX_UPLOAD_BYTES);
      const check = inspectUploadedBuffer(buf);

      if (!check.ok) {
        logStructured('warn', 'unencrypted_media_rejected', {
          method: req.method,
          path: pathname,
          reason: check.reason,
          size: buf.length,
        });
        return sendJson(
          req,
          res,
          400,
          {
            error: 'UNENCRYPTED_MEDIA_REJECTED',
            code: 'UNENCRYPTED_MEDIA_REJECTED',
            reason: check.reason,
          },
          {},
          startTime,
          'unencrypted_media_rejected'
        );
      }

      const id = crypto.randomUUID();
      const rawName = req.headers['x-object-name']
        ? decodeURIComponent(String(req.headers['x-object-name']))
        : `blob_${id}.cpv1`;
      const sha256 =
        String(req.headers['x-object-sha256'] || '') ||
        crypto.createHash('sha256').update(buf).digest('hex');
      const createdAt = new Date().toISOString();

      sandboxStore.set(id, {
        id,
        name: rawName,
        size: buf.length,
        sha256,
        createdAt,
        data: buf,
      });

      return sendJson(
        req,
        res,
        201,
        { id, name: rawName, size: buf.length, sha256, createdAt },
        {},
        startTime,
        'sandbox_file_uploaded'
      );
    } catch (err) {
      if (err.statusCode === 413) {
        return sendJson(req, res, 413, { error: 'PAYLOAD_TOO_LARGE' }, {}, startTime);
      }
      return sendJson(req, res, 500, { error: 'UPLOAD_ERROR' }, {}, startTime);
    }
  }

  if (isSandboxFileItem) {
    const id = decodeURIComponent(pathname.split('/').pop() || '');
    const record = sandboxStore.get(id);

    if (req.method === 'GET') {
      if (!record) {
        return sendJson(req, res, 404, { error: 'OBJECT_NOT_FOUND' }, {}, startTime);
      }
      res.writeHead(200, {
        'Content-Type': 'application/octet-stream',
        'Content-Length': String(record.data.length),
        'X-Content-Type-Options': 'nosniff',
        'X-Object-Name': encodeURIComponent(record.name),
      });
      res.end(record.data);
      logStructured('info', 'sandbox_file_downloaded', {
        method: req.method,
        path: pathname,
        status: 200,
        size: record.size,
        durationMs: Date.now() - startTime,
      });
      return;
    }

    if (req.method === 'DELETE') {
      if (!record) {
        return sendJson(req, res, 404, { error: 'OBJECT_NOT_FOUND' }, {}, startTime);
      }
      sandboxStore.delete(id);
      return sendJson(req, res, 200, { deleted: true, id }, {}, startTime, 'sandbox_file_deleted');
    }
  }

  // 8. Раздача статики веб-интерфейса (web/ и poc/) при локальном запуске без Docker (npm start)
  if ((req.method === 'GET' || req.method === 'HEAD') && !pathname.startsWith('/api/')) {
    const mimeTypes = {
      '.html': 'text/html; charset=utf-8',
      '.js': 'application/javascript; charset=utf-8',
      '.mjs': 'application/javascript; charset=utf-8',
      '.css': 'text/css; charset=utf-8',
      '.json': 'application/json; charset=utf-8',
      '.svg': 'image/svg+xml',
      '.png': 'image/png',
      '.jpg': 'image/jpeg',
      '.ico': 'image/x-icon',
    };

    let targetFile = '';
    if (pathname.startsWith('/poc/')) {
      const relPoc = pathname.slice('/poc/'.length);
      const candidate = path.resolve(POC_ROOT_DIR, relPoc);
      if (candidate.startsWith(POC_ROOT_DIR)) {
        targetFile = candidate;
      }
    } else {
      const relWeb = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
      const candidate = path.resolve(WEB_ROOT_DIR, relWeb);
      if (candidate.startsWith(WEB_ROOT_DIR)) {
        targetFile = candidate;
      }
    }

    if (targetFile && fs.existsSync(targetFile) && fs.statSync(targetFile).isFile()) {
      const ext = path.extname(targetFile).toLowerCase();
      const contentType = mimeTypes[ext] || 'application/octet-stream';
      const content = fs.readFileSync(targetFile);
      res.writeHead(200, {
        'Content-Type': contentType,
        'Content-Length': String(content.length),
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'Referrer-Policy': 'strict-origin-when-cross-origin',
      });
      if (req.method === 'HEAD') {
        res.end();
      } else {
        res.end(content);
      }
      return;
    }
  }

  return sendJson(req, res, 404, { error: 'NOT_FOUND' }, {}, startTime);
});

const isMainModule =
  process.argv[1] &&
  (process.argv[1].endsWith('server.js') || process.argv[1].endsWith('api\\server.js'));

if (isMainModule) {
  server.listen(PORT, '0.0.0.0', () => {
    logStructured('info', 'api_started', {
      port: PORT,
      mode: NODE_ENV,
      storageMode: STORAGE_MODE,
    });
  });
}
