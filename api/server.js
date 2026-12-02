/**
 * Backend API-сервис защищенной фотогалереи CPV1 (Node.js 22 built-in http + crypto, 0 внешних зависимостей).
 *
 * Реализует:
 * 1. GET  /api/health                  — проверка здоровья контейнера (status, uptimeSec, mode, storageMode).
 * 2. GET  /api/config                  — публичная конфигурация клиента (без секретов).
 * 3. Реальный Google OAuth 2.0 (Authorization Code Flow) и защита от CSRF:
 *    - GET  /api/auth/csrf             — выдача CSRF-токена (HttpOnly cookie + JSON).
 *    - GET  /api/auth/google/url       — генерация ссылки Google OAuth 2.0 (scope: drive.file + openid email profile).
 *    - GET  /api/auth/google/callback  — обработка браузерного редиректа от Google (идеально для ПК и смартфонов),
 *                                        реальный обмен code -> access_token + refresh_token через oauth2.googleapis.com,
 *                                        шифрование токенов в HttpOnly cookies и чистый редирект на /.
 *    - POST /api/auth/google/callback  — CSRF-защищенный обмен code на токены (поддержка GIS popup и CI-тестов).
 *    - POST /api/auth/google/refresh   — восстановление/обновление access_token с проверкой CSRF (алиас /api/auth/refresh).
 *    - POST /api/auth/logout           — безопасный выход и очистка HttpOnly сессионных cookies.
 * 4. Sandbox REST API для CI/CD и локального тестирования:
 *    - GET/POST /api/sandbox/files     — список и загрузка контейнеров .cpv1 (алиас /api/sandbox/objects)
 *                                        с жесткой блокировкой открытых JPEG/PNG/GIF/WebP (400 UNENCRYPTED_MEDIA_REJECTED).
 *    - GET/DELETE /api/sandbox/files/:id — скачивание и удаление контейнера.
 *    - GET/POST/DELETE /api/sandbox/vault — метаданные обернутого ключа (vault-meta.json).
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
const APP_ORIGIN = (process.env.APP_ORIGIN || 'http://localhost:18081').replace(/\/+$/, '');
const STORAGE_MODE = process.env.STORAGE_MODE || 'sandbox';
const GOOGLE_CLIENT_ID = (process.env.GOOGLE_CLIENT_ID || 'cpv1-demo-client-id.apps.googleusercontent.com').trim();
const GOOGLE_CLIENT_SECRET = (process.env.GOOGLE_CLIENT_SECRET || '').trim();
const GOOGLE_REDIRECT_URI_ENV = (process.env.GOOGLE_REDIRECT_URI || '').trim();
const MAX_UPLOAD_BYTES = Number(process.env.MAX_UPLOAD_BYTES || 25 * 1024 * 1024); // до 25 МБ (поддержка современных фото со смартфонов)
const SESSION_SECRET_RAW =
  process.env.SESSION_SECRET || '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f';

export const REQUIRED_DRIVE_SCOPE = 'https://www.googleapis.com/auth/drive.file';
const GOOGLE_SCOPE = `${REQUIRED_DRIVE_SCOPE} openid email profile`;

export function hasRequiredDriveScope(scopeStr) {
  if (typeof scopeStr !== 'string') return false;
  return scopeStr.trim().split(/\s+/).includes(REQUIRED_DRIVE_SCOPE);
}
const CSRF_TTL_MS = 15 * 60 * 1000;
const CSRF_MAX_ENTRIES = 5000;
const AUTH_RATE_WINDOW_MS = 60 * 1000;
const AUTH_RATE_MAX_REQ = 40;
const SANDBOX_MAX_TOTAL_BYTES = 128 * 1024 * 1024; // 128 МБ защита ОЗУ в режиме песочницы

// Хранилище в памяти для SandboxRestAdapter, TTL-таблица CSRF и rate-limiter для /api/auth/*
const sandboxStore = new Map();
let sandboxVaultMeta = null;
let sandboxGalleryIndex = null;
const issuedCsrfTokens = new Map(); // token -> expiresAtMs
const authRateMap = new Map(); // ip -> { count, resetAt }

function isSandboxDisabledInProd() {
  return NODE_ENV === 'production' && STORAGE_MODE === 'gdrive' && process.env.ENABLE_SANDBOX_API !== '1';
}

function getClientIp(req) {
  const xff = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  return xff || req.socket?.remoteAddress || 'unknown';
}

function checkAuthRateLimit(req) {
  if (process.env.LOG_SILENT === '1' || NODE_ENV === 'test') return true;
  const now = Date.now();
  const ip = getClientIp(req);
  if (authRateMap.size > 2000) {
    for (const [k, v] of authRateMap.entries()) {
      if (v.resetAt <= now) authRateMap.delete(k);
    }
  }
  const entry = authRateMap.get(ip);
  if (!entry || entry.resetAt <= now) {
    authRateMap.set(ip, { count: 1, resetAt: now + AUTH_RATE_WINDOW_MS });
    return true;
  }
  entry.count += 1;
  return entry.count <= AUTH_RATE_MAX_REQ;
}

// Сигнатуры формата CPV1 и запрещенных открытых медиафайлов
export const CPV1_MAGIC = Buffer.from([0x43, 0x50, 0x56, 0x31, 0x01]); // "CPV1\x01"
export const JPEG_MAGIC = Buffer.from([0xff, 0xd8, 0xff]);
export const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47]);
export const GIF_MAGIC = Buffer.from([0x47, 0x49, 0x46]);

/**
 * Определяет, настроены ли реальные ключи Google OAuth 2.0 из Google Cloud Console.
 */
export function isRealGoogleOAuthConfigured() {
  const validId =
    GOOGLE_CLIENT_ID.includes('.apps.googleusercontent.com') &&
    !GOOGLE_CLIENT_ID.startsWith('your-') &&
    !GOOGLE_CLIENT_ID.startsWith('mock-') &&
    !GOOGLE_CLIENT_ID.startsWith('cpv1-demo-');
  const validSecret =
    GOOGLE_CLIENT_SECRET.length >= 10 &&
    !GOOGLE_CLIENT_SECRET.startsWith('your-') &&
    !GOOGLE_CLIENT_SECRET.startsWith('mock-');
  return validId && validSecret;
}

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

function issueCsrfToken() {
  const now = Date.now();
  if (issuedCsrfTokens.size >= CSRF_MAX_ENTRIES) {
    for (const [tok, exp] of issuedCsrfTokens.entries()) {
      if (exp <= now) issuedCsrfTokens.delete(tok);
    }
    while (issuedCsrfTokens.size >= CSRF_MAX_ENTRIES) {
      const oldestKey = issuedCsrfTokens.keys().next().value;
      issuedCsrfTokens.delete(oldestKey);
    }
  }
  const token = crypto.randomBytes(24).toString('hex');
  issuedCsrfTokens.set(token, now + CSRF_TTL_MS);
  return token;
}

function hasValidCsrfToken(token) {
  if (!token || typeof token !== 'string') return false;
  const exp = issuedCsrfTokens.get(token);
  if (!exp) return false;
  if (exp < Date.now()) {
    issuedCsrfTokens.delete(token);
    return false;
  }
  return true;
}

/**
 * Критическая проверка безопасности загружаемого буфера:
 * Отвергает любые открытые изображения (JPEG, PNG, GIF, WebP) и любые файлы без заголовка "CPV1\x01".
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
  if (
    buf.length >= 12 &&
    buf.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buf.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    return {
      ok: false,
      code: 'UNENCRYPTED_MEDIA_REJECTED',
      error: 'PLAINTEXT_WEBP_REJECTED',
      reason: 'PLAINTEXT_WEBP_REJECTED',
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
 * Надежное получение 32-байтного ключа шифрования сессионных кук (AES-256-GCM).
 * Поддерживает как 64-символьную hex-строку, так и произвольную секретную фразу (через SHA-256).
 */
function getServerSessionKey() {
  if (/^[0-9a-fA-F]{64}$/.test(SESSION_SECRET_RAW)) {
    return Buffer.from(SESSION_SECRET_RAW, 'hex');
  }
  return crypto.createHash('sha256').update(SESSION_SECRET_RAW, 'utf8').digest();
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

function isHttpsRequest(req) {
  const xfProto = String(req.headers['x-forwarded-proto'] || '').toLowerCase();
  if (xfProto === 'https') return true;
  if (APP_ORIGIN.startsWith('https://')) return true;
  return Boolean(req.socket && req.socket.encrypted);
}

function getEffectiveOrigin(req) {
  if (APP_ORIGIN && !APP_ORIGIN.includes('localhost:18081')) {
    return APP_ORIGIN;
  }
  const host = req.headers['x-forwarded-host'] || req.headers['host'] || 'localhost:18081';
  const proto = isHttpsRequest(req) ? 'https' : 'http';
  return `${proto}://${host}`;
}

function getEffectiveRedirectUri(req) {
  if (GOOGLE_REDIRECT_URI_ENV && GOOGLE_REDIRECT_URI_ENV !== 'postmessage') {
    return GOOGLE_REDIRECT_URI_ENV;
  }
  return `${getEffectiveOrigin(req)}/api/auth/google/callback`;
}

function safeDecodeUriComponent(str, fallback) {
  try {
    return decodeURIComponent(str);
  } catch {
    return fallback;
  }
}

function decodeJwtPayload(jwtToken) {
  if (!jwtToken || typeof jwtToken !== 'string') return null;
  const parts = jwtToken.split('.');
  if (parts.length < 2) return null;
  try {
    return JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  } catch {
    return null;
  }
}

/**
 * Реальный серверный обмен авторизационного кода Google OAuth 2.0 на access_token и refresh_token.
 */
async function exchangeGoogleAuthCode(code, redirectUri) {
  const params = new URLSearchParams({
    code,
    client_id: GOOGLE_CLIENT_ID,
    client_secret: GOOGLE_CLIENT_SECRET,
    redirect_uri: redirectUri,
    grant_type: 'authorization_code',
  });

  const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: params.toString(),
  });

  const tokenData = await tokenRes.json().catch(() => ({}));
  if (!tokenRes.ok || !tokenData.access_token) {
    const err = new Error(tokenData.error_description || tokenData.error || `GOOGLE_TOKEN_EXCHANGE_HTTP_${tokenRes.status}`);
    err.oauthError = tokenData.error || 'token_exchange_failed';
    throw err;
  }

  let user = null;
  const idClaims = decodeJwtPayload(tokenData.id_token);
  if (idClaims && (idClaims.email || idClaims.name)) {
    user = {
      name: idClaims.name || idClaims.email?.split('@')[0] || '',
      email: idClaims.email || '',
      picture: idClaims.picture || '',
    };
  } else {
    try {
      const uiRes = await fetch('https://www.googleapis.com/oauth2/v3/userinfo', {
        headers: { Authorization: `Bearer ${tokenData.access_token}` },
      });
      if (uiRes.ok) {
        const ui = await uiRes.json();
        user = {
          name: ui.name || ui.email?.split('@')[0] || '',
          email: ui.email || '',
          picture: ui.picture || '',
        };
      }
    } catch {
      // Не критично — фронтенд также может прочитать профиль из Drive About API
    }
  }

  return {
    accessToken: tokenData.access_token,
    refreshToken: tokenData.refresh_token || '',
    expiresIn: Number(tokenData.expires_in || 3600),
    scope: typeof tokenData.scope === 'string' ? tokenData.scope : '',
    user,
  };
}

/**
 * Реальное обновление access_token через сохраненный refresh_token на сервере Google.
 */
async function refreshGoogleAccessToken(refreshToken) {
  const params = new URLSearchParams({
    refresh_token: refreshToken,
    client_id: GOOGLE_CLIENT_ID,
    client_secret: GOOGLE_CLIENT_SECRET,
    grant_type: 'refresh_token',
  });

  const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: params.toString(),
  });

  const tokenData = await tokenRes.json().catch(() => ({}));
  if (!tokenRes.ok || !tokenData.access_token) {
    const err = new Error(tokenData.error_description || tokenData.error || `GOOGLE_REFRESH_HTTP_${tokenRes.status}`);
    err.oauthError = tokenData.error || 'token_refresh_failed';
    throw err;
  }

  let user = null;
  const idClaims = decodeJwtPayload(tokenData.id_token);
  if (idClaims && (idClaims.email || idClaims.name)) {
    user = {
      name: idClaims.name || idClaims.email?.split('@')[0] || '',
      email: idClaims.email || '',
      picture: idClaims.picture || '',
    };
  }

  return {
    accessToken: tokenData.access_token,
    expiresIn: Number(tokenData.expires_in || 3600),
    scope: typeof tokenData.scope === 'string' ? tokenData.scope : '',
    user,
  };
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
 * 2. Строгая пара заголовков Origin === APP_ORIGIN (или текущий хост) и X-Requested-With === 'CPV1-Client'.
 */
function verifyCsrfRequest(req, parsedBody = {}) {
  const origin = req.headers['origin'];
  const host = req.headers['x-forwarded-host'] || req.headers['host'] || '';
  const xrw = req.headers['x-requested-with'];
  const headerCsrf = req.headers['x-csrf-token'];
  const cookies = parseCookies(req.headers['cookie']);
  const bodyToken = parsedBody?.csrfToken || parsedBody?.state;

  const isSameHostOrigin =
    origin && (origin === `http://${host}` || origin === `https://${host}`);

  if (origin && origin !== APP_ORIGIN && !isSameHostOrigin) {
    return false;
  }

  const candidateToken = headerCsrf || bodyToken;
  if (candidateToken && hasValidCsrfToken(candidateToken)) {
    if (!cookies.cpv1_csrf || cookies.cpv1_csrf === candidateToken) {
      return true;
    }
  }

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
  sandboxGalleryIndex = null;
}

export const server = http.createServer(async (req, res) => {
  const startTime = Date.now();
  const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
  const pathname = url.pathname;
  const secureFlag = isHttpsRequest(req) ? '; Secure' : '';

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
        googleOAuthConfigured: isRealGoogleOAuthConfigured(),
        timestamp: new Date().toISOString(),
      },
      {},
      startTime,
      'health_check'
    );
  }

  // 2. GET / HEAD /api/config
  if ((req.method === 'GET' || req.method === 'HEAD') && pathname === '/api/config') {
    const realOAuth = isRealGoogleOAuthConfigured();
    return sendJson(
      req,
      res,
      200,
      {
        storageMode: realOAuth ? 'gdrive' : STORAGE_MODE,
        googleClientId: realOAuth ? GOOGLE_CLIENT_ID : '',
        googleOAuthConfigured: realOAuth,
        maxUploadBytes: MAX_UPLOAD_BYTES,
      },
      {},
      startTime
    );
  }

  // Rate-limit для эндпоинтов авторизации /api/auth/*
  if (pathname.startsWith('/api/auth/') && !checkAuthRateLimit(req)) {
    return sendJson(req, res, 429, { error: 'TOO_MANY_REQUESTS' }, { 'Retry-After': '60' }, startTime, 'auth_rate_limited');
  }

  // 3. GET /api/auth/csrf — выдача CSRF-токена и HttpOnly cookie
  if (req.method === 'GET' && pathname === '/api/auth/csrf') {
    const csrfToken = issueCsrfToken();
    const cookie = `cpv1_csrf=${csrfToken}; HttpOnly${secureFlag}; SameSite=Lax; Path=/; Max-Age=900`;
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

  // 4. GET /api/auth/google/url — генерация ссылки Google OAuth 2.0 (scope: drive.file + openid email profile)
  if (req.method === 'GET' && pathname === '/api/auth/google/url') {
    const state = issueCsrfToken();
    const redirectUri = getEffectiveRedirectUri(req);
    const reconsent = url.searchParams.get('reconsent') === '1';
    const cookies = parseCookies(req.headers['cookie']);

    const authUrl = new URL('https://accounts.google.com/o/oauth2/v2/auth');
    authUrl.searchParams.set('client_id', GOOGLE_CLIENT_ID);
    authUrl.searchParams.set('redirect_uri', redirectUri);
    authUrl.searchParams.set('response_type', 'code');
    authUrl.searchParams.set('scope', GOOGLE_SCOPE);
    authUrl.searchParams.set('access_type', 'offline');
    authUrl.searchParams.set('include_granted_scopes', 'true');

    if (reconsent) {
      // Повторный запрос разрешения: открываем сразу экран настроек доступа Google с галочкой Google Диска
      authUrl.searchParams.set('prompt', 'consent');
      if (cookies.cpv1_hint) {
        try {
          const hintEmail = decryptSessionToken(cookies.cpv1_hint);
          if (hintEmail && hintEmail.includes('@')) {
            authUrl.searchParams.set('login_hint', hintEmail);
          }
        } catch {
          // Игнорируем поврежденный hint
        }
      }
    } else {
      authUrl.searchParams.set('prompt', 'consent select_account');
    }
    authUrl.searchParams.set('state', state);

    // SameSite=Lax обязателен, чтобы браузер (ПК и смартфон) передал cookie при возврате с accounts.google.com
    const cookie = `cpv1_csrf=${state}; HttpOnly${secureFlag}; SameSite=Lax; Path=/; Max-Age=900`;
    return sendJson(
      req,
      res,
      200,
      { url: authUrl.toString(), state, scope: GOOGLE_SCOPE, redirectUri, reconsent },
      { 'Set-Cookie': cookie },
      startTime,
      'oauth_url_generated'
    );
  }

  // 4.5. GET /api/auth/google/callback — обработка браузерного редиректа от Google (работает на всех телефонах и ПК)
  if (req.method === 'GET' && pathname === '/api/auth/google/callback') {
    const oauthErr = url.searchParams.get('error');
    const code = url.searchParams.get('code');
    const state = url.searchParams.get('state');
    const cookies = parseCookies(req.headers['cookie']);

    if (oauthErr) {
      logStructured('warn', 'oauth_redirect_denied', { reason: oauthErr });
      res.writeHead(302, { Location: `/?auth_error=${encodeURIComponent(oauthErr)}` });
      res.end();
      return;
    }

    if (!code || !state || !hasValidCsrfToken(state) || (cookies.cpv1_csrf && cookies.cpv1_csrf !== state)) {
      logStructured('warn', 'oauth_redirect_csrf_failed', { path: pathname });
      res.writeHead(302, { Location: '/?auth_error=csrf_failed' });
      res.end();
      return;
    }

    issuedCsrfTokens.delete(state);

    if (!isRealGoogleOAuthConfigured()) {
      res.writeHead(302, { Location: '/?auth_error=oauth_not_configured' });
      res.end();
      return;
    }

    try {
      const redirectUri = getEffectiveRedirectUri(req);
      const exchanged = await exchangeGoogleAuthCode(code, redirectUri);

      // Критическая проверка гранулярных прав Google: если пользователь НЕ поставил галочку Google Диска —
      // НЕ сохраняем сломанную сессию, чистим cookies и отправляем на экран повторного открытия настроек доступа Google!
      if (!hasRequiredDriveScope(exchanged.scope)) {
        const resetCookies = [
          `cpv1_rt=; HttpOnly${secureFlag}; SameSite=Strict; Path=/api/auth; Max-Age=0`,
          `cpv1_at=; HttpOnly${secureFlag}; SameSite=Strict; Path=/api/auth; Max-Age=0`,
          `cpv1_csrf=; HttpOnly${secureFlag}; SameSite=Lax; Path=/; Max-Age=0`,
        ];
        if (exchanged.user?.email) {
          resetCookies.push(
            `cpv1_hint=${encryptSessionToken(exchanged.user.email)}; HttpOnly${secureFlag}; SameSite=Lax; Path=/api/auth; Max-Age=600`
          );
        }
        logStructured('warn', 'oauth_missing_drive_scope', {
          status: 302,
          durationMs: Date.now() - startTime,
        });
        res.writeHead(302, {
          Location: '/?auth_error=drive_permission_required',
          'Set-Cookie': resetCookies,
          'Cache-Control': 'no-store',
        });
        res.end();
        return;
      }

      const sessionPayload = JSON.stringify({
        accessToken: exchanged.accessToken,
        expiresAt: Date.now() + exchanged.expiresIn * 1000,
        scope: exchanged.scope,
        user: exchanged.user,
      });

      const setCookies = [
        `cpv1_at=${encryptSessionToken(sessionPayload)}; HttpOnly${secureFlag}; SameSite=Strict; Path=/api/auth; Max-Age=${Math.max(300, exchanged.expiresIn - 60)}`,
        `cpv1_csrf=; HttpOnly${secureFlag}; SameSite=Lax; Path=/; Max-Age=0`,
        `cpv1_hint=; HttpOnly${secureFlag}; SameSite=Lax; Path=/api/auth; Max-Age=0`,
      ];

      if (exchanged.refreshToken) {
        const rtPayload = JSON.stringify({
          refreshToken: exchanged.refreshToken,
          scope: exchanged.scope,
          user: exchanged.user,
        });
        setCookies.push(
          `cpv1_rt=${encryptSessionToken(rtPayload)}; HttpOnly${secureFlag}; SameSite=Strict; Path=/api/auth; Max-Age=2592000`
        );
      }

      logStructured('info', 'oauth_redirect_callback_success', {
        status: 302,
        hasRefreshToken: Boolean(exchanged.refreshToken),
        durationMs: Date.now() - startTime,
      });

      res.writeHead(302, {
        Location: '/',
        'Set-Cookie': setCookies,
        'Cache-Control': 'no-store',
      });
      res.end();
      return;
    } catch (err) {
      logStructured('warn', 'oauth_redirect_exchange_error', { reason: err.oauthError || 'exchange_failed' });
      res.writeHead(302, { Location: '/?auth_error=token_exchange_failed' });
      res.end();
      return;
    }
  }

  // 5. POST /api/auth/* (callback, refresh, logout) с обязательной защитой от CSRF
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

    // 5.1. POST /api/auth/logout — очистка всех сессионных cookies
    if (pathname === '/api/auth/logout') {
      const clearCookies = [
        `cpv1_rt=; HttpOnly${secureFlag}; SameSite=Strict; Path=/api/auth; Max-Age=0`,
        `cpv1_at=; HttpOnly${secureFlag}; SameSite=Strict; Path=/api/auth; Max-Age=0`,
        `cpv1_csrf=; HttpOnly${secureFlag}; SameSite=Lax; Path=/; Max-Age=0`,
      ];
      const keepEmail =
        typeof bodyObj.keepHintEmail === 'string' && bodyObj.keepHintEmail.includes('@')
          ? bodyObj.keepHintEmail.trim().slice(0, 160)
          : '';
      if (keepEmail) {
        clearCookies.push(
          `cpv1_hint=${encryptSessionToken(keepEmail)}; HttpOnly${secureFlag}; SameSite=Lax; Path=/api/auth; Max-Age=600`
        );
      } else {
        clearCookies.push(`cpv1_hint=; HttpOnly${secureFlag}; SameSite=Lax; Path=/api/auth; Max-Age=0`);
      }
      return sendJson(
        req,
        res,
        200,
        { loggedOut: true },
        { 'Set-Cookie': clearCookies },
        startTime,
        'oauth_logout'
      );
    }

    // 5.2. POST /api/auth/google/callback
    if (pathname === '/api/auth/google/callback') {
      const code = bodyObj.code;
      if (!code || typeof code !== 'string') {
        return sendJson(req, res, 400, { error: 'OAUTH_CODE_REQUIRED' }, {}, startTime, 'oauth_missing_code');
      }

      if (isRealGoogleOAuthConfigured()) {
        try {
          const redirectUri = bodyObj.redirectUri || getEffectiveRedirectUri(req);
          const exchanged = await exchangeGoogleAuthCode(code, redirectUri);

          if (!hasRequiredDriveScope(exchanged.scope)) {
            const resetCookies = [
              `cpv1_rt=; HttpOnly${secureFlag}; SameSite=Strict; Path=/api/auth; Max-Age=0`,
              `cpv1_at=; HttpOnly${secureFlag}; SameSite=Strict; Path=/api/auth; Max-Age=0`,
            ];
            if (exchanged.user?.email) {
              resetCookies.push(
                `cpv1_hint=${encryptSessionToken(exchanged.user.email)}; HttpOnly${secureFlag}; SameSite=Lax; Path=/api/auth; Max-Age=600`
              );
            }
            return sendJson(
              req,
              res,
              403,
              { error: 'DRIVE_PERMISSION_REQUIRED', code: 'DRIVE_PERMISSION_REQUIRED' },
              { 'Set-Cookie': resetCookies },
              startTime,
              'oauth_missing_drive_scope'
            );
          }

          const sessionPayload = JSON.stringify({
            accessToken: exchanged.accessToken,
            expiresAt: Date.now() + exchanged.expiresIn * 1000,
            scope: exchanged.scope,
            user: exchanged.user,
          });
          const setCookies = [
            `cpv1_at=${encryptSessionToken(sessionPayload)}; HttpOnly${secureFlag}; SameSite=Strict; Path=/api/auth; Max-Age=${Math.max(300, exchanged.expiresIn - 60)}`,
            `cpv1_hint=; HttpOnly${secureFlag}; SameSite=Lax; Path=/api/auth; Max-Age=0`,
          ];
          if (exchanged.refreshToken) {
            const rtPayload = JSON.stringify({
              refreshToken: exchanged.refreshToken,
              scope: exchanged.scope,
              user: exchanged.user,
            });
            setCookies.push(
              `cpv1_rt=${encryptSessionToken(rtPayload)}; HttpOnly${secureFlag}; SameSite=Strict; Path=/api/auth; Max-Age=2592000`
            );
          }

          return sendJson(
            req,
            res,
            200,
            {
              accessToken: exchanged.accessToken,
              expiresIn: exchanged.expiresIn,
              tokenType: 'Bearer',
              scope: exchanged.scope,
              user: exchanged.user,
            },
            { 'Set-Cookie': setCookies },
            startTime,
            'oauth_callback_success'
          );
        } catch (err) {
          return sendJson(
            req,
            res,
            401,
            { error: 'OAUTH_EXCHANGE_FAILED', code: err.oauthError || 'OAUTH_EXCHANGE_FAILED' },
            {},
            startTime,
            'oauth_callback_failed'
          );
        }
      }

      // Режим CI / локальных тестов без реальных ключей Google Cloud Console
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

    // 5.3. POST /api/auth/google/refresh (и алиас /api/auth/refresh)
    if (pathname === '/api/auth/google/refresh' || pathname === '/api/auth/refresh') {
      const cookies = parseCookies(req.headers['cookie']);

      if (isRealGoogleOAuthConfigured()) {
        // 1. Быстрая проверка действующего краткосрочного токена в cpv1_at (если не запрошено forceRefresh)
        if (!bodyObj.forceRefresh && cookies.cpv1_at) {
          try {
            const parsedAt = JSON.parse(decryptSessionToken(cookies.cpv1_at));
            if (parsedAt.scope !== undefined && !hasRequiredDriveScope(parsedAt.scope)) {
              const resetCookies = [
                `cpv1_rt=; HttpOnly${secureFlag}; SameSite=Strict; Path=/api/auth; Max-Age=0`,
                `cpv1_at=; HttpOnly${secureFlag}; SameSite=Strict; Path=/api/auth; Max-Age=0`,
              ];
              if (parsedAt.user?.email) {
                resetCookies.push(
                  `cpv1_hint=${encryptSessionToken(parsedAt.user.email)}; HttpOnly${secureFlag}; SameSite=Lax; Path=/api/auth; Max-Age=600`
                );
              }
              return sendJson(
                req,
                res,
                403,
                { error: 'DRIVE_PERMISSION_REQUIRED', code: 'DRIVE_PERMISSION_REQUIRED' },
                { 'Set-Cookie': resetCookies },
                startTime,
                'oauth_missing_drive_scope'
              );
            }
            const remainingSec = Math.floor((Number(parsedAt.expiresAt || 0) - Date.now()) / 1000);
            if (parsedAt.accessToken && remainingSec > 60) {
              return sendJson(
                req,
                res,
                200,
                {
                  accessToken: parsedAt.accessToken,
                  expiresIn: remainingSec,
                  tokenType: 'Bearer',
                  scope: parsedAt.scope || GOOGLE_SCOPE,
                  user: parsedAt.user || null,
                },
                {},
                startTime,
                'oauth_session_restored'
              );
            }
          } catch {
            // Истекла или повреждена cpv1_at — пробуем обновить по cpv1_rt
          }
        }

        // 2. Обновление через зашифрованный refresh_token в HttpOnly cookie cpv1_rt
        if (!cookies.cpv1_rt) {
          return sendJson(req, res, 401, { error: 'NO_ACTIVE_SESSION' }, {}, startTime, 'oauth_no_session');
        }

        try {
          const decryptedRtRaw = decryptSessionToken(cookies.cpv1_rt);
          let refreshToken = decryptedRtRaw;
          let savedUser = null;
          if (decryptedRtRaw.startsWith('{')) {
            const parsedRt = JSON.parse(decryptedRtRaw);
            refreshToken = parsedRt.refreshToken;
            savedUser = parsedRt.user || null;
          }

          const refreshed = await refreshGoogleAccessToken(refreshToken);
          const mergedUser = refreshed.user || savedUser;

          if (!hasRequiredDriveScope(refreshed.scope)) {
            const resetCookies = [
              `cpv1_rt=; HttpOnly${secureFlag}; SameSite=Strict; Path=/api/auth; Max-Age=0`,
              `cpv1_at=; HttpOnly${secureFlag}; SameSite=Strict; Path=/api/auth; Max-Age=0`,
            ];
            if (mergedUser?.email) {
              resetCookies.push(
                `cpv1_hint=${encryptSessionToken(mergedUser.email)}; HttpOnly${secureFlag}; SameSite=Lax; Path=/api/auth; Max-Age=600`
              );
            }
            return sendJson(
              req,
              res,
              403,
              { error: 'DRIVE_PERMISSION_REQUIRED', code: 'DRIVE_PERMISSION_REQUIRED' },
              { 'Set-Cookie': resetCookies },
              startTime,
              'oauth_missing_drive_scope'
            );
          }

          const sessionPayload = JSON.stringify({
            accessToken: refreshed.accessToken,
            expiresAt: Date.now() + refreshed.expiresIn * 1000,
            scope: refreshed.scope,
            user: mergedUser,
          });
          const atCookie = `cpv1_at=${encryptSessionToken(sessionPayload)}; HttpOnly${secureFlag}; SameSite=Strict; Path=/api/auth; Max-Age=${Math.max(300, refreshed.expiresIn - 60)}`;

          return sendJson(
            req,
            res,
            200,
            {
              accessToken: refreshed.accessToken,
              expiresIn: refreshed.expiresIn,
              tokenType: 'Bearer',
              scope: refreshed.scope,
              user: mergedUser,
            },
            { 'Set-Cookie': atCookie },
            startTime,
            'oauth_refresh_success'
          );
        } catch {
          return sendJson(req, res, 401, { error: 'INVALID_REFRESH_COOKIE' }, {}, startTime, 'oauth_refresh_failed');
        }
      }

      // Режим CI / локальных тестов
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
    if (isSandboxDisabledInProd()) {
      return sendJson(req, res, 403, { error: 'SANDBOX_DISABLED_IN_PRODUCTION' }, {}, startTime, 'sandbox_prod_blocked');
    }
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
        if (sandboxVaultMeta && req.headers['x-vault-overwrite'] === '0') {
          return sendJson(
            req,
            res,
            409,
            { error: 'VAULT_META_ALREADY_EXISTS', code: 'VAULT_META_ALREADY_EXISTS' },
            {},
            startTime,
            'sandbox_vault_conflict'
          );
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

  // 6.5. Sandbox Encrypted Gallery Index: GET / POST / DELETE /api/sandbox/index
  if (pathname === '/api/sandbox/index') {
    if (isSandboxDisabledInProd()) {
      return sendJson(req, res, 403, { error: 'SANDBOX_DISABLED_IN_PRODUCTION' }, {}, startTime, 'sandbox_prod_blocked');
    }
    if (req.method === 'GET') {
      if (!sandboxGalleryIndex) {
        return sendJson(req, res, 404, { error: 'GALLERY_INDEX_NOT_FOUND' }, {}, startTime);
      }
      res.writeHead(200, {
        'Content-Type': 'application/octet-stream',
        'Content-Length': String(sandboxGalleryIndex.length),
        'X-Content-Type-Options': 'nosniff',
        'Cache-Control': 'no-store',
      });
      res.end(sandboxGalleryIndex);
      return;
    }

    if (req.method === 'POST') {
      try {
        const buf = await readRequestBody(req, 8 * 1024 * 1024);
        const check = inspectUploadedBuffer(buf);
        if (!check.ok) {
          return sendJson(
            req,
            res,
            400,
            { error: 'UNENCRYPTED_MEDIA_REJECTED', code: 'UNENCRYPTED_MEDIA_REJECTED', reason: check.reason },
            {},
            startTime,
            'unencrypted_index_rejected'
          );
        }
        sandboxGalleryIndex = buf;
        return sendJson(req, res, 200, { saved: true, size: buf.length }, {}, startTime, 'sandbox_index_saved');
      } catch {
        return sendJson(req, res, 500, { error: 'INDEX_SAVE_ERROR' }, {}, startTime);
      }
    }

    if (req.method === 'DELETE') {
      sandboxGalleryIndex = null;
      return sendJson(req, res, 200, { cleared: true }, {}, startTime, 'sandbox_index_cleared');
    }
  }

  // 7. Sandbox Files REST API: /api/sandbox/files и обратная совместимость с /api/sandbox/objects
  const isSandboxFilesRoot = pathname === '/api/sandbox/files' || pathname === '/api/sandbox/objects';
  const isSandboxFileItem =
    pathname.startsWith('/api/sandbox/files/') || pathname.startsWith('/api/sandbox/objects/');

  if (req.method === 'GET' && isSandboxFilesRoot) {
    if (isSandboxDisabledInProd()) {
      return sendJson(req, res, 403, { error: 'SANDBOX_DISABLED_IN_PRODUCTION' }, {}, startTime, 'sandbox_prod_blocked');
    }
    const includeThumbs = url.searchParams.get('includeThumbs') === '1';
    const files = Array.from(sandboxStore.values())
      .filter((item) => includeThumbs || item.kind !== 'thumb')
      .map((item) => ({
        id: item.id,
        name: item.name,
        kind: item.kind || 'photo',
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

      if (isSandboxDisabledInProd()) {
        return sendJson(req, res, 403, { error: 'SANDBOX_DISABLED_IN_PRODUCTION' }, {}, startTime, 'sandbox_prod_blocked');
      }

      let currentSandboxBytes = 0;
      for (const rec of sandboxStore.values()) currentSandboxBytes += rec.size;
      if (currentSandboxBytes + buf.length > SANDBOX_MAX_TOTAL_BYTES) {
        return sendJson(req, res, 507, { error: 'SANDBOX_STORAGE_QUOTA_EXCEEDED' }, {}, startTime, 'sandbox_quota_exceeded');
      }

      const id = crypto.randomUUID();
      const rawName = req.headers['x-object-name']
        ? safeDecodeUriComponent(String(req.headers['x-object-name']), `blob_${id}.cpv1`)
        : `blob_${id}.cpv1`;
      const sha256 =
        String(req.headers['x-object-sha256'] || '') ||
        crypto.createHash('sha256').update(buf).digest('hex');
      const kind = req.headers['x-object-kind'] === 'thumb' ? 'thumb' : 'photo';
      const createdAt = new Date().toISOString();

      sandboxStore.set(id, {
        id,
        name: rawName,
        kind,
        size: buf.length,
        sha256,
        createdAt,
        data: buf,
      });

      return sendJson(
        req,
        res,
        201,
        { id, name: rawName, kind, size: buf.length, sha256, createdAt },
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
    const id = safeDecodeUriComponent(pathname.split('/').pop() || '', '');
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
      '.webp': 'image/webp',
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
        'Cache-Control': 'no-cache, must-revalidate',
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
      googleOAuthConfigured: isRealGoogleOAuthConfigured(),
    });
  });
}
